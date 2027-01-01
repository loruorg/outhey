//! Postgres-backed rate limiting.
//!
//! The table already exists (`0063_rate_limit_idempotency.sql`): a fixed-window
//! counter partitioned by `window_start`, so old windows are disposed of by a
//! partition drop rather than a `DELETE`. One indexed upsert per policy, and
//! never a read-then-write — `tp_db::repo::rate_limit` owns that statement and
//! fails its own build if the shape ever changes.
//!
//! The class taxonomy and the header contract are binding (design-api.md §3);
//! the numbers come from config with the design-api.md §3.1 defaults, and are
//! `[PRODUCT]` guesses to be re-derived from measured p99s (SPEC.md §7.23). Both
//! the IETF `RateLimit-*` headers and the legacy `X-RateLimit-*` mirrors are
//! emitted, and they always agree because they are rendered from one decision.
//!
//! # Keying: what a request is allowed to say about itself
//!
//! - **Unauthenticated routes** are keyed by IP, and the address is only
//!   believed under the rules in [`client_ip`].
//! - **Authenticated routes** are keyed by API key and by workspace as well.
//!   Those two dimensions come from a *verified* principal
//!   ([`Subjects::for_principal`]) or a resolved tenant, never from a header a
//!   client can write. A client that could name its own workspace could hand
//!   itself a fresh allowance on every request, which is the same as having no
//!   limit at all.
//!
//! # Trusting `X-Forwarded-For`
//!
//! Only when the peer is inside `TP_TRUSTED_PROXIES`. This is the whole ball
//! game: if any hop may set the header, a client sets it itself, gets a new
//! subject key per request, and the limiter counts to one forever. With a known
//! peer that is not a configured proxy the header is ignored outright.
//!
//! # Degradation: fail-open or fail-closed, per class — and why the *reason*
//! decides it too
//!
//! When the database cannot answer there is no single right response, so the
//! choice is made per class and recorded in [`degrade`]. `auth`, `send`, `bulk`
//! and `expensive` fail **closed**: an unmetered login endpoint is a
//! brute-force window, and the other three spend money, sending reputation, or
//! a prospect's patience. `read`, `write`, `analytics`, `tracking`, `public`
//! and `webhook_ingest` fail **open**: refusing the whole API because the
//! *limiter* is unavailable turns a degraded dependency into a total outage,
//! and a request that really needs the database will fail on its own merits a
//! moment later.
//!
//! Every one of those fail-open reasons is written against a single scenario:
//! **the database is unreachable**. Under that premise the limiter's failure
//! and the traffic are independent events, and the reasoning is sound. It is
//! not the only way this call fails. `docs/self-host/scaling.md` ("The rate
//! limiter's counter is also one row") measured SQLSTATE `55P03` on 50-way
//! contention against the counter row — a failure *produced by request volume*:
//!
//! ```text
//! flood → contention on the counter row → limiter times out
//!       → class degrades open → flood runs unmetered
//! ```
//!
//! "With the database down they would mostly fail anyway" is true of an outage
//! and false here: the database is fine and serving every other query. So the
//! degradation choice is a function of the class **and** of why the limiter
//! could not answer ([`Unavailable`], [`response_to`]). A lock timeout on the
//! counter row is evidence of load, and the right answer to evidence of load is
//! to limit, not to stop limiting.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use tp_app::AppCtx;
use tp_app::config::{RateLimitConfig, TrustedProxy};
use tp_app::services::identity::{AuthError, Principal};
use tp_db::counters::{self, RateClass};
use tp_db::repo::rate_limit::{
    self as repo, AUTH_WINDOW_SECONDS, Dimension, Outcome, Policy, PolicyDecision,
};
use tp_domain::ids::{ApiKeyId, WorkspaceId};

use crate::AppState;
use crate::error::{ApiError, ErrorCode};

/// IETF header names (the `ratelimit-headers` field names design-api.md §3.2
/// fixes).
const RATELIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");
const RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("ratelimit-limit");
const RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("ratelimit-remaining");
const RATELIMIT_RESET: HeaderName = HeaderName::from_static("ratelimit-reset");

/// Legacy mirrors. Most existing client code in this category reads these, so
/// both sets are emitted, and both are rendered from the same decision so they
/// cannot drift.
const X_RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("x-ratelimit-limit");
const X_RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");
const X_RATELIMIT_RESET: HeaderName = HeaderName::from_static("x-ratelimit-reset");

/// The `send` class burst ceiling: 20 requests, refilling at 120/min.
///
/// A fixed window is the wrong shape for sending — it permits a whole window's
/// worth in the first instant of every window, which is exactly the burst that
/// trips a provider throttle. The token bucket refills arithmetically inside its
/// upsert, so it is still one statement.
const SEND_BURST_CAPACITY: f32 = 20.0;
/// Tokens per second, matching the 120-per-minute class ceiling.
const SEND_REFILL_PER_SECOND: f32 = 2.0;

/// How long a `503` from a fail-closed class asks the client to wait when the
/// limiter could not reach the database.
const LIMITER_UNAVAILABLE_RETRY_SECONDS: u64 = 5;

/// How long a `503` from a **contended** counter asks the client to wait.
///
/// One second rather than five, matching what the HTTP edge already answers for
/// a bare [`tp_db::DbError::LockTimeout`] (`crates/tp-api/src/error.rs`): "the
/// queue it lost is a queue of single commits". The counter upsert is one
/// autocommitted statement, so the row this request could not reach is free
/// again in milliseconds; five seconds would be describing an outage that is
/// not happening.
const LIMITER_CONTENDED_RETRY_SECONDS: u64 = 1;

/// The rate-limit class a route declares, carried as a request extension.
///
/// A newtype rather than a bare [`RateClass`] so it cannot collide with another
/// extension of the same type, and so the mount site reads as the assertion it
/// is making about the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class(pub RateClass);

/// What a class does when the limiter itself cannot answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Degrade {
    /// Let the request through. Chosen where refusing turns a degraded
    /// dependency into an outage and the abuse a limit prevents is bounded.
    Open,
    /// Refuse with `503 service_unavailable` and a `Retry-After`. Chosen where
    /// an unmetered window is itself the harm.
    Closed,
}

/// The per-class choice, stated in one place so it can be reviewed as a set.
#[must_use]
#[expect(
    clippy::match_same_arms,
    reason = "the arms share an answer but not a reason; merging them would delete the reasoning"
)]
pub const fn degrade(class: RateClass) -> Degrade {
    match class {
        // An unmetered login endpoint is a brute-force window; a login outage
        // is an inconvenience. Nothing about this trade is close.
        RateClass::Auth => Degrade::Closed,
        // These spend money, sending reputation, or a prospect's patience. With
        // the database down they would mostly fail anyway, so failing closed
        // costs little that was going to work.
        RateClass::Send | RateClass::Bulk | RateClass::Expensive => Degrade::Closed,
        // The general API surface. Refusing every read and write because the
        // *limiter* is unavailable is a self-inflicted outage.
        RateClass::Read | RateClass::Write | RateClass::Analytics => Degrade::Open,
        // Public surfaces. A dropped pixel is a lost data point, not an outage,
        // and a dropped provider callback is an event we cannot ask for again.
        RateClass::Tracking | RateClass::Public | RateClass::WebhookIngest => Degrade::Open,
    }
}

/// Why the limiter could not answer.
///
/// [`degrade`] is written against exactly one of these, and conflating them is
/// how a flood switches the limiter off. The distinction is not a refinement of
/// the policy — it is the premise the policy was reasoned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// The database is unreachable, the pool is exhausted, the statement was
    /// cancelled, or the schema is mid-migration. **The limiter's failure and
    /// the traffic are independent**: the flood did not cause this and would
    /// not have been stopped by a limiter that was working, because everything
    /// else the request needs is down too. This is the scenario every
    /// fail-open reason in [`degrade`] is written for.
    Outage,
    /// SQLSTATE `55P03` on the counter row: this statement queued for the
    /// counter and gave up. **Something else was writing the same counter at
    /// the same moment**, which is the definition of the load the limiter
    /// exists to bound — and a database that is down cannot produce it, because
    /// producing it requires another session holding a row lock in the very
    /// table the limiter is being asked about.
    Contention,
}

impl Unavailable {
    /// Which of the two this error is.
    ///
    /// # Only `55P03` counts as load, deliberately
    ///
    /// [`tp_db::DbError::PoolTimeout`] is the tempting second member and it is
    /// left out on purpose. `docs/self-host/scaling.md` records that the same
    /// convoy surfaces as a pool timeout one layer up — "while pooled
    /// connections sit in a contended upsert, requests behind them exhaust
    /// `acquire_timeout`" — so *some* pool timeouts really are evidence of
    /// load. But a pool timeout is also exactly what a database that has
    /// stopped answering produces, and the two are indistinguishable from here.
    /// Reading it as contention would fail `read`, `write` and `tracking`
    /// closed during a genuine outage, which is precisely the self-inflicted
    /// outage the fail-open policy exists to prevent. `55P03` is the only code
    /// that cannot be produced by an absent database, so it is the only one
    /// treated as proof of load.
    #[must_use]
    pub const fn classify(error: &tp_db::DbError) -> Self {
        if error.is_lock_timeout() {
            Self::Contention
        } else {
            Self::Outage
        }
    }

    /// The metric label and the word used in the log line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outage => "outage",
            Self::Contention => "contention",
        }
    }
}

/// What actually happens: the class's declared choice, read against the reason.
///
/// An outage gets [`degrade`] unchanged — that policy is careful and its
/// fail-open arms are right about the scenario they describe. Contention
/// overrides it to [`Degrade::Closed`] for **every** class, which for the four
/// that already fail closed is not a change at all. Refusing a request because
/// the counter it must be charged against is being hammered is not a limiter
/// breaking; it is a limiter working with the only evidence it managed to
/// collect.
#[must_use]
pub const fn response_to(class: RateClass, cause: Unavailable) -> Degrade {
    match cause {
        Unavailable::Outage => degrade(class),
        Unavailable::Contention => Degrade::Closed,
    }
}

/// The ceilings for one class, per dimension. `0` means unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassLimits {
    /// Per workspace, across every key and session in it.
    pub workspace: u32,
    /// Per API key.
    pub api_key: u32,
    /// Per IP.
    pub ip: u32,
    /// Per account. `auth` only.
    pub account: u32,
    /// Per tracking host. `tracking` only.
    pub host: u32,
    /// The window width in seconds.
    pub window_seconds: i64,
}

impl ClassLimits {
    /// The design-api.md §3.1 defaults, before the operator's config applies.
    #[must_use]
    pub const fn defaults(class: RateClass) -> Self {
        match class {
            // "10 / 15 min per IP, and 5 / 15 min per account (whichever
            // first). Failures counted; successes reset the account counter."
            RateClass::Auth => Self {
                workspace: 0,
                api_key: 0,
                ip: 10,
                account: 5,
                host: 0,
                window_seconds: AUTH_WINDOW_SECONDS,
            },
            RateClass::Read => Self::per_minute(1_200, 600, 600),
            RateClass::Write => Self::per_minute(600, 300, 300),
            RateClass::Bulk | RateClass::Expensive => Self::per_minute(60, 30, 30),
            RateClass::Send | RateClass::Analytics => Self::per_minute(120, 60, 60),
            // Deliberately loose: scanners and corporate proxies hit these, and
            // a dropped open is a lost data point rather than a failed request.
            RateClass::Tracking => Self {
                workspace: 0,
                api_key: 0,
                ip: 600,
                account: 0,
                host: 10_000,
                window_seconds: repo::WINDOW_SECONDS,
            },
            RateClass::Public => Self::per_minute(0, 0, 120),
            // Signature-verified before any work; this limit is a floodgate,
            // not an authorization check.
            RateClass::WebhookIngest => Self::per_minute(0, 0, 600),
        }
    }

    const fn per_minute(workspace: u32, api_key: u32, ip: u32) -> Self {
        Self {
            workspace,
            api_key,
            ip,
            account: 0,
            host: 0,
            window_seconds: repo::WINDOW_SECONDS,
        }
    }

    /// Apply the operator's three configured ceilings.
    ///
    /// `TP_API_RATE_LIMIT`, `TP_UI_RATE_LIMIT` and `TP_ANON_RATE_LIMIT` are
    /// instance-wide caps, so they **tighten** a class rather than replacing it.
    /// An operator who lowers the API ceiling means it for every class; one who
    /// raises it has not thereby decided that bulk imports should now run at
    /// that rate.
    ///
    /// Each cap governs the dimension it is named for and no other:
    ///
    /// - `ui_per_minute` — the workspace dimension, which is what a browser
    ///   session spends.
    /// - `api_per_minute` — the API-key dimension.
    /// - `anon_per_minute` — the IP dimension of the **unauthenticated** classes
    ///   only. It is documented as "requests per minute per IP,
    ///   unauthenticated", and applying it to the per-IP dimension of `read`
    ///   would quietly clamp the specification's 600 down to the anonymous
    ///   default for callers who are not anonymous at all. `tracking` and
    ///   `webhook_ingest` are excluded as well: their per-IP numbers are loose
    ///   on purpose, and tightening them throws away opens and provider
    ///   callbacks.
    #[must_use]
    pub fn with_config(self, class: RateClass, config: &RateLimitConfig) -> Self {
        let anon_applies = matches!(class, RateClass::Public | RateClass::Auth);
        Self {
            workspace: tighten(self.workspace, config.ui_per_minute),
            api_key: tighten(self.api_key, config.api_per_minute),
            ip: if anon_applies {
                tighten(self.ip, config.anon_per_minute)
            } else {
                self.ip
            },
            ..self
        }
    }

    /// The effective limits for a class on this instance.
    #[must_use]
    pub fn resolve(class: RateClass, config: &RateLimitConfig) -> Self {
        Self::defaults(class).with_config(class, config)
    }
}

/// The tighter of two ceilings.
///
/// `0` means unlimited on **either** side, and unlimited wins: a class that does
/// not limit a dimension does not acquire one because the instance has a cap for
/// some other dimension, and an operator who sets a cap to `0` has said they
/// want no limit rather than a limit of nothing.
const fn tighten(limit: u32, cap: u32) -> u32 {
    match (limit, cap) {
        (0, _) | (_, 0) => 0,
        (limit, cap) if cap < limit => cap,
        (limit, _) => limit,
    }
}

/// Everything this request has *proved* it may be counted against.
///
/// Each field is `None` until the request proves that identity. There is
/// deliberately no constructor that takes a workspace from a header.
#[derive(Debug, Clone, Default)]
pub struct Subjects {
    /// The resolved client address.
    pub ip: Option<IpAddr>,
    /// The account an `auth` attempt names, before hashing.
    pub account: Option<String>,
    /// A verified API key.
    pub api_key: Option<ApiKeyId>,
    /// A verified workspace.
    pub workspace: Option<WorkspaceId>,
    /// The tracking host, for the `tracking` class.
    pub host: Option<String>,
}

impl Subjects {
    /// Address-only — everything an unauthenticated route knows.
    #[must_use]
    pub const fn from_ip(ip: Option<IpAddr>) -> Self {
        Self {
            ip,
            account: None,
            api_key: None,
            workspace: None,
            host: None,
        }
    }

    /// Add the key and workspace an **authenticated** request proved.
    ///
    /// For a session this is the workspace that session selected. A handler that
    /// has already resolved a tenant should prefer [`Subjects::for_workspace`],
    /// which is the workspace authorization actually ran against.
    #[must_use]
    pub fn for_principal(mut self, principal: &Principal) -> Self {
        match principal {
            Principal::Session(session) => {
                self.workspace = session.active_workspace_id;
            }
            Principal::ApiKey(key) => {
                self.api_key = Some(key.key_id);
                self.workspace = key.workspace_id;
            }
        }
        self
    }

    /// Name the workspace a resolved tenant scope authorized.
    #[must_use]
    pub const fn for_workspace(mut self, workspace_id: WorkspaceId) -> Self {
        self.workspace = Some(workspace_id);
        self
    }

    /// Name the account an `auth` attempt is for.
    #[must_use]
    pub fn for_account(mut self, identifier: impl Into<String>) -> Self {
        self.account = Some(identifier.into());
        self
    }

    /// Name the tracking host.
    #[must_use]
    pub fn for_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }
}

/// Build a class's policy set, **narrowest dimension first**.
///
/// Order is load-bearing: `tp_db::repo::rate_limit::evaluate` stops at the first
/// refusal, so a request an IP limit already refused never bumps the workspace
/// counter. The other order would let one flooding address exhaust a whole
/// workspace's allowance for every legitimate user on it.
#[must_use]
pub fn policies_for(
    class: RateClass,
    subjects: &Subjects,
    config: &RateLimitConfig,
) -> Vec<Policy> {
    let limits = ClassLimits::resolve(class, config);
    let name = class.as_str();
    let mut policies = Vec::with_capacity(4);

    if let Some(ip) = subjects.ip {
        policies.push(Policy {
            name: format!("{name}-ip"),
            dimension: Dimension::Ip,
            subject_key: repo::ip_subject(ip),
            class,
            limit: limits.ip,
            window_seconds: limits.window_seconds,
        });
    }
    if let Some(account) = subjects.account.as_deref() {
        policies.push(Policy {
            name: format!("{name}-account"),
            dimension: Dimension::Account,
            subject_key: repo::account_subject(account),
            class,
            limit: limits.account,
            window_seconds: limits.window_seconds,
        });
    }
    if let Some(host) = subjects.host.as_deref() {
        policies.push(Policy {
            name: format!("{name}-host"),
            dimension: Dimension::Host,
            subject_key: repo::host_subject(host),
            class,
            limit: limits.host,
            window_seconds: limits.window_seconds,
        });
    }
    if let Some(key_id) = subjects.api_key {
        policies.push(Policy {
            name: format!("{name}-key"),
            dimension: Dimension::ApiKey,
            subject_key: repo::api_key_subject(key_id),
            class,
            limit: limits.api_key,
            window_seconds: limits.window_seconds,
        });
    }
    if let Some(workspace_id) = subjects.workspace {
        policies.push(Policy {
            name: name.to_owned(),
            dimension: Dimension::Workspace,
            subject_key: repo::workspace_subject(workspace_id),
            class,
            limit: limits.workspace,
            window_seconds: limits.window_seconds,
        });
    }

    // A ceiling of zero is unlimited, and an upsert to learn that a policy
    // permits everything is an upsert wasted.
    policies.retain(|policy| policy.limit > 0);
    policies
}

/// The headers design-api.md §3.2 requires, rendered from one decision set.
#[derive(Debug, Clone, Default)]
pub struct RateLimitHeaders {
    policy: Option<HeaderValue>,
    binding: Option<PolicyDecision>,
}

impl RateLimitHeaders {
    /// Build them from an evaluation.
    #[must_use]
    pub fn from_outcome(outcome: &Outcome) -> Self {
        Self {
            policy: render_policy(&outcome.evaluated),
            binding: outcome.binding.clone(),
        }
    }

    /// `true` when there is nothing to describe — an unlimited class, or a
    /// fail-open class whose limiter could not answer. Inventing a remaining
    /// count in either case would be a lie about a number clients pace on.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.binding.is_none() && self.policy.is_none()
    }

    /// Write the headers onto a response.
    ///
    /// Emitted on **every** rate-limited response, not only on `429`: a client
    /// that can only see its budget after exceeding it cannot pace itself.
    pub fn apply(&self, headers: &mut HeaderMap) {
        if let Some(policy) = self.policy.clone() {
            headers.insert(RATELIMIT_POLICY, policy);
        }
        let Some(binding) = self.binding.as_ref() else {
            return;
        };
        insert_number(headers, RATELIMIT_LIMIT, u64::from(binding.limit));
        insert_number(headers, RATELIMIT_REMAINING, u64::from(binding.remaining));
        insert_number(headers, RATELIMIT_RESET, binding.retry_after_seconds);

        insert_number(headers, X_RATELIMIT_LIMIT, u64::from(binding.limit));
        insert_number(headers, X_RATELIMIT_REMAINING, u64::from(binding.remaining));
        // The legacy mirror is epoch seconds, matching the older de-facto
        // convention; the IETF one is delta-seconds. Both describe the same
        // instant, which is why they are rendered from one decision.
        insert_number(
            headers,
            X_RATELIMIT_RESET,
            u64::try_from(binding.reset_at.timestamp()).unwrap_or(0),
        );
    }

    /// Put this set on a problem response.
    #[must_use]
    pub fn attach(&self, error: ApiError) -> ApiError {
        let mut map = HeaderMap::new();
        self.apply(&mut map);
        let mut error = error;
        for (name, value) in &map {
            error = error.with_header(name.clone(), value.clone());
        }
        error
    }
}

/// `"read";q=1200;w=60;pk=:workspace:, "read-key";q=600;w=60;pk=:key:`
fn render_policy(decisions: &[PolicyDecision]) -> Option<HeaderValue> {
    let rendered = decisions
        .iter()
        .filter(|decision| !decision.is_unlimited())
        .map(|decision| {
            format!(
                "\"{}\";q={};w={};pk=:{}:",
                decision.name,
                decision.limit,
                decision.window_seconds,
                decision.dimension.as_str()
            )
        })
        .collect::<Vec<_>>();
    if rendered.is_empty() {
        return None;
    }
    HeaderValue::from_str(&rendered.join(", ")).ok()
}

fn insert_number(headers: &mut HeaderMap, name: HeaderName, value: u64) {
    if let Ok(rendered) = HeaderValue::from_str(&value.to_string()) {
        headers.insert(name, rendered);
    }
}

/// Count this request, and refuse it if a policy is exhausted.
///
/// Returns the headers to put on the response when the request may proceed, and
/// a fully-formed `429` — headers, `Retry-After`, and the `policy` and `scope`
/// extension members design-api.md §3.2 permits on this one problem type — when
/// it may not.
///
/// # Errors
///
/// `429 rate_limited` when a policy is exhausted; `503 service_unavailable`
/// when the limiter cannot answer and this class does not run unmetered for
/// that reason ([`response_to`]) — either because the class fails closed on an
/// outage ([`degrade`]) or because the counter row was contended, which is
/// evidence of the very load the class is limited for.
pub async fn enforce(
    ctx: &AppCtx,
    class: RateClass,
    subjects: &Subjects,
) -> Result<RateLimitHeaders, ApiError> {
    let policies = policies_for(class, subjects, &ctx.config().http.rate_limits);
    if policies.is_empty() {
        return Ok(RateLimitHeaders::default());
    }
    let now = ctx.clock().now();

    let outcome = match repo::evaluate(ctx.pool(), &policies, now).await {
        Ok(outcome) => outcome,
        Err(error) => return on_limiter_failure(class, &error),
    };

    let headers = RateLimitHeaders::from_outcome(&outcome);
    if let Some(refused) = outcome.evaluated.iter().find(|decision| !decision.allowed) {
        return Err(refusal(class, refused, &headers));
    }

    // The `send` class additionally smooths bursts. It runs only once the fixed
    // windows have agreed, so a request that was going to be refused anyway
    // never spends a token.
    if class == RateClass::Send
        && let Some(workspace_id) = subjects.workspace
    {
        match check_send_burst(ctx, workspace_id, now).await {
            Ok(()) => {}
            Err(error) => return Err(headers.attach(error)),
        }
    }

    Ok(headers)
}

/// The token-bucket half of the `send` class.
///
/// The subject is suffixed, so the bucket is a **different row** from the
/// workspace's fixed window even though both are `(subject, 'send', window)`.
/// Sharing the row would have the fixed-window upsert leave `tokens` null for
/// the token-bucket upsert to do arithmetic on, and have each request counted
/// twice against the minute ceiling.
async fn check_send_burst(
    ctx: &AppCtx,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let subject = burst_subject(workspace_id);
    let decision = match counters::token_bucket(
        ctx.pool(),
        &subject,
        RateClass::Send,
        SEND_BURST_CAPACITY,
        SEND_REFILL_PER_SECOND,
        now,
    )
    .await
    {
        Ok(decision) => decision,
        // `send` fails closed, so this is always an error; going through the
        // same function keeps the metric and the log line identical.
        Err(error) => return on_limiter_failure(RateClass::Send, &error).map(|_| ()),
    };
    if decision.allowed {
        return Ok(());
    }
    Err(ApiError::with_detail(
        ErrorCode::RateLimited,
        "workspace burst limit for class \"send\" (20 requests, refilling at 120/60s) exhausted",
    )
    .with_extension("policy", "send-burst")
    .with_extension("scope", Dimension::Workspace.as_str())
    .with_retry_after(1))
}

/// The subject key of a workspace's `send` burst bucket.
///
/// Deliberately not the workspace's own subject: `rate_bucket` is keyed by
/// `(subject_key, class, window_start)`, so the two would be one row.
#[must_use]
pub fn burst_subject(workspace_id: WorkspaceId) -> String {
    format!("{}#burst", repo::workspace_subject(workspace_id))
}

/// The `429`, with the detail line design-api.md §3.2 shows.
fn refusal(class: RateClass, refused: &PolicyDecision, headers: &RateLimitHeaders) -> ApiError {
    let detail = format!(
        "{} limit for class \"{}\" ({}/{}s) exhausted",
        refused.dimension.as_str(),
        class.as_str(),
        refused.limit,
        refused.window_seconds,
    );
    headers.attach(
        ApiError::with_detail(ErrorCode::RateLimited, detail)
            .with_extension("policy", refused.name.clone())
            .with_extension("scope", refused.dimension.as_str())
            .with_retry_after(refused.retry_after_seconds),
    )
}

/// The limiter could not answer. Apply the class's choice for **this reason**.
///
/// `Ok(empty headers)` is a request allowed through unmetered; `Err` is a
/// `503`. Nothing here invents a count, because a `RateLimit-Remaining` we did
/// not measure is worse than no header at all — and that holds for the shed
/// path too: a contended counter is a decision that was never taken, not a
/// budget that was found to be spent.
fn on_limiter_failure(
    class: RateClass,
    error: &tp_db::DbError,
) -> Result<RateLimitHeaders, ApiError> {
    let cause = Unavailable::classify(error);
    let choice = response_to(class, cause);
    // `cause` is the label that makes the other two readable. "The limiter went
    // unmetered 40,000 times" says something very different once you know
    // whether it happened during a restart or under attack.
    metrics::counter!(
        "outhey_rate_limit_unavailable_total",
        "class" => class.as_str(),
        "degrade" => match choice { Degrade::Open => "open", Degrade::Closed => "closed" },
        "cause" => cause.as_str(),
    )
    .increment(1);

    match (choice, cause) {
        (Degrade::Open, _) => {
            tracing::warn!(
                %error,
                class = class.as_str(),
                cause = cause.as_str(),
                "the rate limiter could not reach the database; this class runs unmetered rather \
                 than refusing traffic"
            );
            Ok(RateLimitHeaders::default())
        }
        (Degrade::Closed, Unavailable::Contention) => {
            tracing::warn!(
                %error,
                class = class.as_str(),
                cause = cause.as_str(),
                "the rate limiter timed out on a contended counter row; the contention is itself \
                 evidence of the load this class is limited for, so the request is shed rather \
                 than let through unmetered"
            );
            Err(ApiError::with_detail(
                ErrorCode::ServiceUnavailable,
                format!(
                    "the rate limiter for the \"{}\" class could not get its turn on a contended \
                     counter; the request is shed rather than counted twice or not at all",
                    class.as_str()
                ),
            )
            .with_retry_after(LIMITER_CONTENDED_RETRY_SECONDS))
        }
        (Degrade::Closed, Unavailable::Outage) => {
            tracing::error!(
                %error,
                class = class.as_str(),
                cause = cause.as_str(),
                "the rate limiter could not reach the database; this class does not run unmetered"
            );
            Err(ApiError::with_detail(
                ErrorCode::ServiceUnavailable,
                format!(
                    "the rate limiter is unavailable and the \"{}\" class does not run unmetered",
                    class.as_str()
                ),
            )
            .with_retry_after(LIMITER_UNAVAILABLE_RETRY_SECONDS))
        }
    }
}

// ── The client address ──────────────────────────────────────────────────────

/// Resolve the address this request may be counted against.
///
/// The rules, in order:
///
/// 1. **A peer that is not a trusted proxy is the client.** `X-Forwarded-For` is
///    ignored entirely — a direct client that could set it would mint itself a
///    new subject key per request and never reach a limit.
/// 2. **A peer that *is* a trusted proxy** means the header was written by
///    something we believe. The client is then the rightmost entry that is not
///    itself a trusted proxy; entries further left were appended from whatever
///    the client claimed and are attacker-controlled.
/// 3. **No peer address** (the process was not served with `ConnectInfo`) falls
///    back to the same rightmost-untrusted walk, but only when proxies are
///    configured. With neither, there is nothing trustworthy to key on.
/// 4. **A Cloudflare server** stands for the visitor that it names
///    ([`super::cloudflare::visitor`]).
///
/// `None` is not "allow": [`enforce`] simply has no IP policy to apply, and
/// every other dimension the request proved still binds. The alternative —
/// pooling all unattributable requests into one shared bucket — is an
/// instance-wide outage rather than a limit on an instance that never learns
/// peer addresses.
#[must_use]
pub fn client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    proxies: &[TrustedProxy],
) -> Option<IpAddr> {
    let forwarded = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok());

    let caller = match peer {
        Some(peer) if !proxies.iter().any(|proxy| proxy.contains(peer)) => Some(peer),
        Some(peer) => rightmost_untrusted(forwarded, proxies).or(Some(peer)),
        None if proxies.is_empty() => None,
        None => rightmost_untrusted(forwarded, proxies),
    };
    caller.map(|addr| super::cloudflare::visitor(addr, headers))
}

/// The rightmost `X-Forwarded-For` entry that is not itself a trusted proxy.
fn rightmost_untrusted(forwarded: Option<&str>, proxies: &[TrustedProxy]) -> Option<IpAddr> {
    forwarded?
        .split(',')
        .rev()
        .filter_map(|entry| parse_forwarded_entry(entry.trim()))
        .find(|addr| !proxies.iter().any(|proxy| proxy.contains(*addr)))
}

/// Parse one `X-Forwarded-For` entry, which may carry a port or brackets.
fn parse_forwarded_entry(entry: &str) -> Option<IpAddr> {
    if let Ok(addr) = entry.parse::<IpAddr>() {
        return Some(addr);
    }
    if let Ok(socket) = entry.parse::<SocketAddr>() {
        return Some(socket.ip());
    }
    let trimmed = entry.strip_prefix('[')?.strip_suffix(']')?;
    trimmed.parse::<IpAddr>().ok()
}

/// The peer address, when the server was built with `ConnectInfo`.
#[must_use]
pub fn peer_addr(request: &Request) -> Option<IpAddr> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

// ── The layer ───────────────────────────────────────────────────────────────

/// The class a route declared, or a safe default derived from its method.
///
/// A route that forgot to declare one is limited as `read` or `write` rather
/// than not at all: an unlimited default is how a route ends up unmetered
/// without anybody deciding that it should be.
#[must_use]
pub fn class_of(request: &Request) -> RateClass {
    if let Some(Class(class)) = request.extensions().get::<Class>() {
        return *class;
    }
    match *request.method() {
        Method::GET | Method::HEAD | Method::OPTIONS => RateClass::Read,
        _ => RateClass::Write,
    }
}

/// The IP-keyed rate-limit layer.
///
/// Mount it with the route group's class as an extension:
///
/// ```ignore
/// use axum::{Extension, middleware::from_fn_with_state};
/// use tp_api::middleware::rate_limit::{self, Class};
/// use tp_db::counters::RateClass;
///
/// router
///     .layer(from_fn_with_state(state.clone(), rate_limit::middleware))
///     .layer(Extension(Class(RateClass::Public)));
/// ```
///
/// It applies the **IP** dimension only, because a layer runs before the
/// `Authenticated` extractor and so before any key or workspace has been
/// proved. Authenticated routes get their key and workspace policies by calling
/// [`enforce`] with [`Subjects::for_principal`] once they hold a principal.
/// Keying a pre-auth layer on a *claimed* identity would let a caller spend
/// somebody else's allowance simply by naming them.
pub async fn middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let class = class_of(&request);
    let subjects = Subjects::from_ip(client_ip(
        peer_addr(&request),
        request.headers(),
        &state.ctx.config().trusted_proxies,
    ));

    let headers = match enforce(&state.ctx, class, &subjects).await {
        Ok(headers) => headers,
        Err(error) => return error.into_response(),
    };

    let mut response = next.run(request).await;
    headers.apply(response.headers_mut());
    response
}

// ── The `auth` class, which counts failures rather than requests ────────────

/// Forget an account's counter after a successful authentication.
///
/// design-api.md §3.1: "Failures counted; successes reset the account counter."
/// Without this, a user who mistypes their password four times and then gets it
/// right stays one attempt from a lockout for the rest of the window.
///
/// The IP counter is deliberately **not** reset: one successful login from an
/// address does not vouch for the next ten guesses from it.
///
/// # Errors
///
/// Any database failure. A caller should log it and carry on — the consequence
/// is a limit left slightly too strict, which is the safe direction.
pub async fn clear_account_attempts(ctx: &AppCtx, identifier: &str) -> Result<(), ApiError> {
    repo::reset(
        ctx.pool(),
        &repo::account_subject(identifier),
        RateClass::Auth,
    )
    .await
    .map(|_removed| ())
    .map_err(ApiError::from)
}

/// One authentication attempt, held across the call that decides it.
///
/// This is the whole reason the `auth` class is not on the layer. A tower layer
/// runs before the handler knows whether the credential was right, so it can
/// only count *requests*; a user who signs in successfully ten times in a
/// quarter of an hour would be locked out for succeeding. design-api.md §3.1 is
/// explicit — "failures counted; successes reset the account counter" — and
/// that sentence can only be honoured from inside the handler.
///
/// Two lines at the call site:
///
/// ```ignore
/// let attempt = AuthAttempt::new(address).for_account(&body.email);
/// let outcome = match service.login(&body.email, &body.password, …).await {
///     Ok(outcome) => outcome,
///     Err(error) => return Err(attempt.failed(ctx, error).await),
/// };
/// attempt.succeeded(ctx).await;
/// ```
///
/// # What this is not
///
/// It is not the account lockout. [`tp_app::services::identity::LockoutPolicy`]
/// is, and it runs *before* the password is verified, so a correct guess after
/// a run of wrong ones is still refused. This counter is the per-IP and
/// per-account ceiling of design-api.md §3.1: it bounds how much of the
/// instance one address may spend, and it deliberately never refuses a caller
/// who got their password right.
#[derive(Debug, Clone)]
pub struct AuthAttempt {
    subjects: Subjects,
}

impl AuthAttempt {
    /// An attempt from an address, before the account it names is known.
    #[must_use]
    pub const fn new(ip: Option<IpAddr>) -> Self {
        Self {
            subjects: Subjects::from_ip(ip),
        }
    }

    /// Name the account this attempt is for.
    ///
    /// The identifier is hashed into the subject key by
    /// [`tp_db::repo::rate_limit::account_subject`], so no address is stored in
    /// the counter table.
    #[must_use]
    pub fn for_account(mut self, identifier: &str) -> Self {
        self.subjects = self.subjects.for_account(identifier);
        self
    }

    /// The subjects this attempt would be counted against.
    #[must_use]
    pub const fn subjects(&self) -> &Subjects {
        &self.subjects
    }

    /// Count this failure and produce the response the client gets.
    ///
    /// A refusal from a spent budget **supersedes** the original error: a caller
    /// that has used its allowance is being refused for rate, and answering
    /// `401 invalid_credentials` an eleventh time invites a twelfth guess. When
    /// there is budget left the original error is returned with the
    /// `RateLimit-*` headers attached, so a client can see itself approaching
    /// the ceiling before it arrives.
    ///
    /// Refusals that are not guesses — a malformed body, a closed instance, a
    /// database outage — pass through uncounted
    /// ([`AuthError::is_failed_attempt`]).
    pub async fn failed(&self, ctx: &AppCtx, error: AuthError) -> ApiError {
        let counts = error.is_failed_attempt();
        let mapped = crate::middleware::auth::map_auth_error(error);
        if !counts {
            return mapped;
        }
        match enforce(ctx, RateClass::Auth, &self.subjects).await {
            Ok(headers) => headers.attach(mapped),
            Err(refusal) => refusal,
        }
    }

    /// Forget the account's failed attempts.
    ///
    /// design-api.md §3.1: "successes reset the account counter". Without this a
    /// user who mistypes their password four times and then gets it right stays
    /// one attempt from a refusal for the rest of the window.
    ///
    /// The **IP** counter is deliberately left alone: one person signing in
    /// from an address does not vouch for the next ten guesses from it.
    ///
    /// A database failure here is logged and swallowed. The consequence is a
    /// counter left stricter than it should be, which is the safe direction, and
    /// failing a login that has already succeeded would be the worse answer.
    pub async fn succeeded(&self, ctx: &AppCtx) {
        let Some(account) = self.subjects.account.as_deref() else {
            return;
        };
        if let Err(error) = clear_account_attempts(ctx, account).await {
            tracing::warn!(
                %error,
                "could not clear an account's failed-attempt counter after a successful \
                 authentication; the account keeps a stricter allowance until the window rolls over"
            );
        }
    }

    /// Count this request against the `auth` class whatever its outcome.
    ///
    /// For the one endpoint in the class that has no failure to count:
    /// `POST /auth/password/forgot` answers `202` for an address with no
    /// account, in the same shape as for one that has (the enumeration defence),
    /// so there is no failure the handler could report. Left uncounted it is an
    /// unmetered way to have this instance send mail to an arbitrary address.
    ///
    /// # Errors
    ///
    /// `429 rate_limited` when the budget is spent, `503` when the limiter
    /// cannot answer — `auth` fails closed ([`degrade`]).
    pub async fn spend(&self, ctx: &AppCtx) -> Result<RateLimitHeaders, ApiError> {
        enforce(ctx, RateClass::Auth, &self.subjects).await
    }
}

// ── The dimensions a handler can prove and a layer cannot ───────────────────

/// Count a request against the workspace and API key it **proved**.
///
/// The layer cannot do this. It runs before the `Authenticated` extractor, so
/// the only workspace it could read is one the caller *claims* — and a caller
/// who may name its own workspace hands itself a fresh allowance on every
/// request, which is the same as having no limit at all. By the time a handler
/// holds a [`Principal`] the identity has been verified against the database,
/// and these two dimensions become countable.
///
/// The IP dimension has already been counted by the layer for this request, so
/// it is deliberately **not** passed again here: counting it twice would halve
/// every per-IP ceiling in the table.
///
/// The returned headers describe the workspace and key budgets, but the layer
/// writes its own `RateLimit-*` set over the response on the way out, so a
/// handler that simply propagates the refusal and drops the headers loses
/// nothing it could have kept. Describing both dimensions in one header set
/// needs the layer to merge what the handler measured, which it cannot do
/// today; the numbers a client currently paces on are the per-IP ones.
///
/// # Errors
///
/// `429 rate_limited` when a policy is exhausted; `503 service_unavailable`
/// when the limiter cannot answer and the class fails closed.
pub async fn enforce_for_principal(
    ctx: &AppCtx,
    class: RateClass,
    principal: &Principal,
) -> Result<RateLimitHeaders, ApiError> {
    enforce(ctx, class, &Subjects::default().for_principal(principal)).await
}

/// Count a request against the workspace a resolved tenant scope authorized.
///
/// Prefer this to [`enforce_for_principal`] in a handler that has already
/// resolved a tenant: the workspace authorization actually ran against is the
/// honest one to charge, and for a group-scoped key it is not the same as the
/// one on the key.
///
/// # Errors
///
/// As [`enforce_for_principal`].
pub async fn enforce_for_workspace(
    ctx: &AppCtx,
    class: RateClass,
    workspace_id: WorkspaceId,
    api_key: Option<ApiKeyId>,
) -> Result<RateLimitHeaders, ApiError> {
    let subjects = Subjects {
        api_key,
        ..Subjects::default()
    }
    .for_workspace(workspace_id);
    enforce(ctx, class, &subjects).await
}

/// The client address, resolved by the same rules the layer uses.
///
/// An extractor rather than a function so a handler cannot accidentally resolve
/// it a different way — from `X-Forwarded-For` alone, say, which is the mistake
/// that makes the whole limiter decorative. It is infallible: a request whose
/// address cannot be established honestly carries `None`, and
/// [`policies_for`] then simply has no IP policy to apply.
///
/// This is **not** the same value as `ClientInfo::ip`, which is `None` whenever
/// no proxy is configured because it feeds an API key's IP allowlist and must
/// fail closed there. A limiter that discarded the peer address on every
/// direct-connect instance would leave the per-IP dimension of the `auth` class
/// permanently unbound, so this one falls back to the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub Option<IpAddr>);

impl axum::extract::FromRequestParts<AppState> for ClientAddress {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());
        Ok(Self(client_ip(
            peer,
            &parts.headers,
            &state.ctx.config().trusted_proxies,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies(specs: &[&str]) -> Vec<TrustedProxy> {
        specs
            .iter()
            .map(|spec| TrustedProxy::parse(spec).expect("valid CIDR"))
            .collect()
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_str(value).expect("valid header"),
        );
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("valid address")
    }

    #[test]
    fn a_direct_client_cannot_forge_its_own_source_address() {
        // The whole ball game. The peer is not a trusted proxy, so the header it
        // wrote is worth nothing and the socket wins.
        let resolved = client_ip(
            Some(ip("203.0.113.9")),
            &forwarded("1.2.3.4"),
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("203.0.113.9")));
    }

    #[test]
    fn with_no_configured_proxies_the_header_is_ignored_outright() {
        let resolved = client_ip(Some(ip("203.0.113.9")), &forwarded("1.2.3.4"), &[]);
        assert_eq!(resolved, Some(ip("203.0.113.9")));
    }

    #[test]
    fn a_trusted_peer_makes_the_rightmost_untrusted_entry_the_client() {
        // `claimed, client, proxy` — everything left of the trusted hop was
        // appended from something we do not believe.
        let resolved = client_ip(
            Some(ip("10.0.0.7")),
            &forwarded("9.9.9.9, 198.51.100.4, 10.0.0.7"),
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("198.51.100.4")));
    }

    #[test]
    fn a_visitor_behind_cloudflare_has_an_address_of_their_own() {
        let mut headers = forwarded("104.22.28.144");
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.4"));
        let resolved = client_ip(Some(ip("10.0.0.7")), &headers, &proxies(&["10.0.0.0/8"]));
        assert_eq!(resolved, Some(ip("198.51.100.4")));
    }

    #[test]
    fn a_header_of_nothing_but_proxies_falls_back_to_the_peer() {
        let resolved = client_ip(
            Some(ip("10.0.0.7")),
            &forwarded("10.0.0.1, 10.0.0.7"),
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("10.0.0.7")));
    }

    #[test]
    fn entries_may_carry_a_port_or_brackets() {
        assert_eq!(
            parse_forwarded_entry("198.51.100.4:44321"),
            Some(ip("198.51.100.4"))
        );
        assert_eq!(
            parse_forwarded_entry("[2001:db8::1]:443"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(
            parse_forwarded_entry("[2001:db8::1]"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(parse_forwarded_entry("not-an-address"), None);
    }

    #[test]
    fn with_no_peer_and_no_proxies_there_is_nothing_trustworthy_to_key_on() {
        // `None` rather than one shared "unknown" bucket: on an instance that
        // never learns peer addresses, a shared bucket is an outage, not a
        // limit.
        assert_eq!(client_ip(None, &forwarded("1.2.3.4"), &[]), None);
        assert_eq!(client_ip(None, &HeaderMap::new(), &[]), None);
    }

    #[test]
    fn with_no_peer_but_configured_proxies_the_header_is_still_walked() {
        let resolved = client_ip(
            None,
            &forwarded("198.51.100.4, 10.0.0.7"),
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("198.51.100.4")));
    }

    #[test]
    fn the_class_defaults_are_the_numbers_the_specification_states() {
        let read = ClassLimits::defaults(RateClass::Read);
        assert_eq!((read.workspace, read.api_key, read.ip), (1_200, 600, 600));
        let write = ClassLimits::defaults(RateClass::Write);
        assert_eq!((write.workspace, write.api_key, write.ip), (600, 300, 300));
        let auth = ClassLimits::defaults(RateClass::Auth);
        assert_eq!((auth.ip, auth.account), (10, 5));
        assert_eq!(auth.window_seconds, 900);
        let tracking = ClassLimits::defaults(RateClass::Tracking);
        assert_eq!((tracking.ip, tracking.host), (600, 10_000));
        assert_eq!(ClassLimits::defaults(RateClass::Public).ip, 120);
        assert_eq!(ClassLimits::defaults(RateClass::WebhookIngest).ip, 600);
        assert_eq!(ClassLimits::defaults(RateClass::Bulk).workspace, 60);
        assert_eq!(ClassLimits::defaults(RateClass::Send).workspace, 120);
    }

    #[test]
    fn the_configured_ceiling_tightens_a_class_and_never_loosens_it() {
        let strict = RateLimitConfig {
            api_per_minute: 100,
            ui_per_minute: 200,
            anon_per_minute: 50,
        };
        let read = ClassLimits::resolve(RateClass::Read, &strict);
        assert_eq!(
            (read.workspace, read.api_key, read.ip),
            (200, 100, 600),
            "the anonymous cap governs anonymous classes; `read` callers are not anonymous"
        );
        // The class it is named for does move.
        assert_eq!(ClassLimits::resolve(RateClass::Public, &strict).ip, 50);

        let generous = RateLimitConfig {
            api_per_minute: 100_000,
            ui_per_minute: 100_000,
            anon_per_minute: 100_000,
        };
        let bulk = ClassLimits::resolve(RateClass::Bulk, &generous);
        assert_eq!(
            (bulk.workspace, bulk.api_key, bulk.ip),
            (60, 30, 30),
            "raising the instance ceiling must not raise a class's own limit"
        );
    }

    #[test]
    fn zero_means_unlimited_on_both_sides_of_the_ceiling() {
        // Unlimited wins in both directions. A class that does not limit a
        // dimension must not acquire one from an instance cap, and an operator
        // who sets a cap to `0` asked for no limit, not a limit of nothing.
        assert_eq!(tighten(0, 0), 0);
        assert_eq!(tighten(0, 500), 0);
        assert_eq!(tighten(500, 0), 0);
        assert_eq!(tighten(500, 100), 100);
        assert_eq!(tighten(100, 500), 100);
    }

    #[test]
    fn the_loose_public_classes_are_not_clamped_by_the_anonymous_ceiling() {
        let strict = RateLimitConfig {
            api_per_minute: 600,
            ui_per_minute: 1_200,
            anon_per_minute: 30,
        };
        assert_eq!(ClassLimits::resolve(RateClass::Tracking, &strict).ip, 600);
        assert_eq!(
            ClassLimits::resolve(RateClass::WebhookIngest, &strict).ip,
            600
        );
        // …but an ordinary public route is.
        assert_eq!(ClassLimits::resolve(RateClass::Public, &strict).ip, 30);
    }

    #[test]
    fn policies_are_ordered_narrowest_first_so_a_refusal_stops_early() {
        let subjects = Subjects::from_ip(Some(ip("198.51.100.4"))).for_account("alice@example.com");
        let policies = policies_for(RateClass::Auth, &subjects, &config());
        let dimensions: Vec<_> = policies.iter().map(|policy| policy.dimension).collect();
        assert_eq!(dimensions, vec![Dimension::Ip, Dimension::Account]);
        assert!(policies.iter().all(|policy| policy.window_seconds == 900));
        assert!(
            policies
                .iter()
                .all(|policy| !policy.subject_key.contains("alice")),
            "the account subject is a digest, not an address"
        );
    }

    #[test]
    fn an_authenticated_request_is_counted_on_every_dimension_it_proved() {
        let subjects = Subjects {
            ip: Some(ip("198.51.100.4")),
            api_key: Some(ApiKeyId::from_uuid(uuid::Uuid::nil())),
            workspace: Some(WorkspaceId::from_uuid(uuid::Uuid::nil())),
            ..Subjects::default()
        };
        let policies = policies_for(RateClass::Read, &subjects, &config());
        let dimensions: Vec<_> = policies.iter().map(|policy| policy.dimension).collect();
        assert_eq!(
            dimensions,
            vec![Dimension::Ip, Dimension::ApiKey, Dimension::Workspace],
            "IP first: a flood must not spend the workspace's allowance"
        );
        let names: Vec<_> = policies.iter().map(|policy| policy.name.clone()).collect();
        assert_eq!(names, vec!["read-ip", "read-key", "read"]);
    }

    #[test]
    fn an_unlimited_dimension_costs_no_upsert() {
        // `public` has no workspace or key ceiling, so a request carrying both
        // must still produce exactly one policy.
        let subjects = Subjects {
            ip: Some(ip("198.51.100.4")),
            api_key: Some(ApiKeyId::from_uuid(uuid::Uuid::nil())),
            workspace: Some(WorkspaceId::from_uuid(uuid::Uuid::nil())),
            ..Subjects::default()
        };
        let policies = policies_for(RateClass::Public, &subjects, &config());
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].dimension, Dimension::Ip);
    }

    #[test]
    fn a_request_that_proved_nothing_has_nothing_to_count() {
        let policies = policies_for(RateClass::Read, &Subjects::default(), &config());
        assert!(policies.is_empty());
    }

    #[test]
    fn a_session_is_keyed_on_its_workspace_and_never_on_a_header() {
        let subjects = Subjects::from_ip(Some(ip("198.51.100.4")))
            .for_workspace(WorkspaceId::from_uuid(uuid::Uuid::nil()));
        assert_eq!(
            subjects.workspace,
            Some(WorkspaceId::from_uuid(uuid::Uuid::nil()))
        );
        assert!(subjects.api_key.is_none());
    }

    #[test]
    fn the_headers_describe_the_binding_policy_in_both_conventions() {
        let outcome = Outcome {
            evaluated: vec![
                decision("read-ip", Dimension::Ip, true, 600, 599),
                decision("read", Dimension::Workspace, true, 1_200, 42),
            ],
            binding: Some(decision("read", Dimension::Workspace, true, 1_200, 42)),
        };
        let mut headers = HeaderMap::new();
        RateLimitHeaders::from_outcome(&outcome).apply(&mut headers);

        assert_eq!(headers[RATELIMIT_LIMIT], "1200");
        assert_eq!(headers[RATELIMIT_REMAINING], "42");
        assert_eq!(headers[RATELIMIT_RESET], "37", "delta-seconds, not a stamp");
        assert_eq!(headers[X_RATELIMIT_LIMIT], "1200");
        assert_eq!(headers[X_RATELIMIT_REMAINING], "42");
        assert_eq!(
            headers[X_RATELIMIT_RESET], "1786026780",
            "the legacy mirror is epoch seconds"
        );
        assert_eq!(
            headers[RATELIMIT_POLICY],
            "\"read-ip\";q=600;w=60;pk=:ip:, \"read\";q=1200;w=60;pk=:workspace:"
        );
    }

    #[test]
    fn the_two_header_sets_always_agree_on_the_ceiling() {
        let outcome = Outcome {
            evaluated: vec![decision("write-key", Dimension::ApiKey, false, 300, 0)],
            binding: Some(decision("write-key", Dimension::ApiKey, false, 300, 0)),
        };
        let mut headers = HeaderMap::new();
        RateLimitHeaders::from_outcome(&outcome).apply(&mut headers);
        assert_eq!(headers[RATELIMIT_LIMIT], headers[X_RATELIMIT_LIMIT]);
        assert_eq!(headers[RATELIMIT_REMAINING], headers[X_RATELIMIT_REMAINING]);
    }

    #[test]
    fn nothing_is_claimed_when_nothing_was_measured() {
        // A fail-open class whose limiter is down emits no headers at all,
        // rather than a remaining count nobody counted.
        let empty = RateLimitHeaders::default();
        assert!(empty.is_empty());
        let mut headers = HeaderMap::new();
        empty.apply(&mut headers);
        assert!(headers.is_empty());
    }

    #[test]
    fn a_refusal_carries_retry_after_policy_and_scope() {
        let refused = decision("read-ip", Dimension::Ip, false, 600, 0);
        let outcome = Outcome {
            evaluated: vec![refused.clone()],
            binding: Some(refused.clone()),
        };
        let error = refusal(
            RateClass::Read,
            &refused,
            &RateLimitHeaders::from_outcome(&outcome),
        );
        assert_eq!(error.code(), ErrorCode::RateLimited);
        assert_eq!(error.status(), http::StatusCode::TOO_MANY_REQUESTS);

        let problem = error.to_problem_json();
        assert_eq!(problem["policy"], "read-ip");
        assert_eq!(problem["scope"], "ip");
        assert_eq!(
            problem["detail"],
            "ip limit for class \"read\" (600/60s) exhausted"
        );
    }

    #[test]
    fn the_send_burst_bucket_is_a_different_row_from_the_send_window() {
        // `rate_bucket` is keyed by `(subject_key, class, window_start)`. One
        // row for both would leave `tokens` null for the token-bucket upsert to
        // do arithmetic on, and would count every send twice against the
        // minute ceiling.
        let workspace_id = WorkspaceId::from_uuid(uuid::Uuid::nil());
        assert_ne!(
            burst_subject(workspace_id),
            tp_db::repo::rate_limit::workspace_subject(workspace_id)
        );
    }

    #[test]
    fn every_class_states_its_degradation_and_the_dangerous_ones_fail_closed() {
        // Auth failing open is a brute-force window; the general API failing
        // closed is an outage. Both directions are wrong somewhere, so the
        // choice is per class and this test is the record of it.
        assert_eq!(degrade(RateClass::Auth), Degrade::Closed);
        assert_eq!(degrade(RateClass::Send), Degrade::Closed);
        assert_eq!(degrade(RateClass::Bulk), Degrade::Closed);
        assert_eq!(degrade(RateClass::Expensive), Degrade::Closed);
        assert_eq!(degrade(RateClass::Read), Degrade::Open);
        assert_eq!(degrade(RateClass::Write), Degrade::Open);
        assert_eq!(degrade(RateClass::Analytics), Degrade::Open);
        assert_eq!(degrade(RateClass::Tracking), Degrade::Open);
        assert_eq!(degrade(RateClass::Public), Degrade::Open);
        assert_eq!(degrade(RateClass::WebhookIngest), Degrade::Open);
    }

    #[test]
    fn a_fail_open_class_is_allowed_through_unmetered_and_says_nothing() {
        let outcome =
            on_limiter_failure(RateClass::Read, &unreachable_database()).expect("read fails open");
        assert!(outcome.is_empty());
    }

    #[test]
    fn a_fail_closed_class_answers_503_with_a_retry_after() {
        let error = on_limiter_failure(RateClass::Auth, &unreachable_database())
            .expect_err("auth fails closed");
        assert_eq!(error.code(), ErrorCode::ServiceUnavailable);
        assert_eq!(error.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(error.to_string().contains("auth"));
    }

    // ── The reason, not only the class (#72) ────────────────────────────────

    #[test]
    fn only_a_lock_timeout_on_the_counter_is_read_as_evidence_of_load() {
        // `55P03` is the one code an absent database cannot produce: making it
        // requires another session holding a row lock in the table we are
        // asking about.
        assert_eq!(
            Unavailable::classify(&tp_db::DbError::LockTimeout),
            Unavailable::Contention
        );

        // Everything else is the scenario `degrade` was written for. The pool
        // timeout is the deliberate exclusion: the same convoy does surface as
        // one, but so does a database that has stopped answering, and reading
        // it as load would fail `read` closed during a real outage.
        for outage in [
            unreachable_database(),
            tp_db::DbError::Unreachable {
                detail: "connection refused".to_owned(),
            },
            tp_db::DbError::Serialization {
                sqlstate: "40001".to_owned(),
            },
            tp_db::DbError::Sql(sqlx::Error::WorkerCrashed),
        ] {
            assert_eq!(
                Unavailable::classify(&outage),
                Unavailable::Outage,
                "only 55P03 is proof of load: {outage}"
            );
        }
    }

    #[test]
    fn an_outage_still_gets_exactly_the_policy_degrade_states() {
        // The guard on the thing task #72 was told not to do. Inverting the
        // fail-open classes wholesale would trade a real availability property
        // for a threat that exists on one error code, so on the outage premise
        // this must be `degrade` unchanged, class for class.
        for class in ALL_CLASSES {
            assert_eq!(
                response_to(class, Unavailable::Outage),
                degrade(class),
                "the outage policy for {} must be untouched",
                class.as_str()
            );
        }
        // And the six that fail open really do still run unmetered.
        for class in ALL_CLASSES
            .into_iter()
            .filter(|class| degrade(*class) == Degrade::Open)
        {
            assert!(
                on_limiter_failure(class, &unreachable_database())
                    .expect("an outage leaves the fail-open classes open")
                    .is_empty(),
                "{} must still fail open on an unreachable database",
                class.as_str()
            );
        }
    }

    #[test]
    fn a_contended_counter_never_runs_unmetered_whatever_the_class() {
        // The defect. A flood contends with itself on the counter row, the
        // upsert times out, and under the old code the six fail-open classes
        // answered that by switching the limiter off for exactly the traffic
        // that broke it.
        for class in ALL_CLASSES {
            assert_eq!(
                response_to(class, Unavailable::Contention),
                Degrade::Closed,
                "{} must shed rather than run unmetered under contention",
                class.as_str()
            );
            let error = on_limiter_failure(class, &contended_counter())
                .expect_err("contention is never let through");
            assert_eq!(error.code(), ErrorCode::ServiceUnavailable);
            assert_eq!(error.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn the_shed_is_a_503_that_says_it_is_contention_and_asks_for_one_second() {
        // A shed and an outage are both `503`, and an operator reading a log
        // or a client reading `Retry-After` should be able to tell which. The
        // contended counter is free again in milliseconds; the outage is not.
        let shed = on_limiter_failure(RateClass::Tracking, &contended_counter())
            .expect_err("tracking sheds under contention");
        // A 5xx never carries an internal detail on the wire, so the cause has
        // to be legible from `Display`, which is what reaches the log.
        assert!(
            shed.to_problem_json().get("detail").is_none(),
            "a 503 must not leak an internal detail to the client"
        );
        let logged = shed.to_string();
        assert!(
            logged.contains("contended counter"),
            "the log line must name the cause, got {logged}"
        );
        assert_eq!(retry_after(shed), Some("1".to_owned()));

        let outage =
            on_limiter_failure(RateClass::Auth, &unreachable_database()).expect_err("auth is shut");
        assert_eq!(retry_after(outage), Some("5".to_owned()));
    }

    /// Every class, so a new one cannot be added without deciding these.
    const ALL_CLASSES: [RateClass; 10] = [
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
    ];

    /// The `Retry-After` a failure actually puts on the wire.
    fn retry_after(error: ApiError) -> Option<String> {
        error
            .into_response()
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }

    /// SQLSTATE `55P03` on the counter row: somebody else is writing it.
    fn contended_counter() -> tp_db::DbError {
        tp_db::DbError::LockTimeout
    }

    #[test]
    fn a_route_that_declared_no_class_is_limited_rather_than_unmetered() {
        let get = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/campaigns")
            .body(axum::body::Body::empty())
            .expect("valid request");
        assert_eq!(class_of(&get), RateClass::Read);

        let post = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/campaigns")
            .body(axum::body::Body::empty())
            .expect("valid request");
        assert_eq!(class_of(&post), RateClass::Write);

        let mut declared = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .body(axum::body::Body::empty())
            .expect("valid request");
        declared.extensions_mut().insert(Class(RateClass::Auth));
        assert_eq!(class_of(&declared), RateClass::Auth);
    }

    fn unreachable_database() -> tp_db::DbError {
        tp_db::DbError::from(sqlx::Error::PoolTimedOut)
    }

    fn config() -> RateLimitConfig {
        RateLimitConfig {
            api_per_minute: 600,
            ui_per_minute: 1_200,
            anon_per_minute: 120,
        }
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
            reset_at: DateTime::from_timestamp(1_786_026_780, 0).unwrap_or(DateTime::UNIX_EPOCH),
            retry_after_seconds: 37,
        }
    }
}
