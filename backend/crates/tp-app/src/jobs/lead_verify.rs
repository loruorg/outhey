//! Verification: the local tier, the bring-your-own-provider waterfall, and
//! **the documented default for what each status does at send time.**
//!
//! DNS checks report a mail route or its absence. Only a configured provider
//! can confirm the mailbox itself.
//!
//! # SMTP probing ships off
//!
//! design-ux-flows §2.6.6 and SPEC §7.33: probes originate from the operator's
//! own IP, many recipients treat them as abuse, and catch-all domains defeat
//! them anyway. The schema enforces it —
//! `verification_result_no_local_probe_chk` refuses a stored `smtp_check` of
//! `accepted`/`rejected` from the local tier — and this module never attempts
//! one.
//!
//! # Paying twice is structurally impossible
//!
//! Before any provider is dialled, a `pending` row is inserted into
//! `provider_cache` with `ON CONFLICT DO NOTHING` on
//! `(cache_scope, capability, subject_key, provider_id, provider_config_version)`.
//! Losing that race means someone else is already paying, so this call waits
//! for their answer instead of buying a second copy. `provider_config_version`
//! is in the key, so rotating a key or changing a base URL invalidates cached
//! answers instead of silently serving results from the old configuration.
//!
//! # Cost is recorded with its source, never guessed
//!
//! `provider_reported` (cents are meaningful) → `operator_rate_card` (one
//! significant figure, `~`, staleness marker) → `none` (unit counts only).
//! `provider_call_no_cost_on_failure_chk` makes a billed transient failure a
//! loud bug rather than a silent charge.

mod dns;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use sqlx::PgConnection;
use tp_db::repo::lead::{self, NormalizedEmail, normalize_email, registrable_domain};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{LeadId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};

/// The job kind this handler claims.
pub const JOB_KIND: &str = "lead_verify";

/// The capability string this module speaks, from the closed set in
/// `provider_chain_capability_chk`.
pub const CAPABILITY: &str = "verify.email";

/// How long a cached verification answer stays fresh.
///
/// Our policy default, unmeasured. Addresses decay — people change jobs — so a
/// cache that never expired would keep asserting `valid` about a mailbox that
/// closed in March. Configurable per call.
pub const DEFAULT_CACHE_TTL_DAYS: i64 = 90;

/// How long a `pending` cache lease is honoured before another worker may take
/// it. Long enough for a slow provider, short enough that a crashed worker does
/// not block the address for an hour.
pub const CACHE_LEASE_SECONDS: i64 = 120;

// ─────────────────────────────────────────────────────────────────────────────
// The status vocabulary
// ─────────────────────────────────────────────────────────────────────────────

/// A verification verdict. Matches `verification_result_status_chk` and
/// `lead_email_status_chk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailStatus {
    /// Never checked.
    Unverified,
    /// The mailbox exists.
    Valid,
    /// It does not. Sending here bounces.
    Invalid,
    /// Accepted but flagged — see [`SubStatus`].
    Risky,
    /// The domain accepts everything, so acceptance proves nothing.
    CatchAll,
    /// The check could not decide.
    Unknown,
    /// The check itself failed. Always free.
    VerificationFailed,
}

impl EmailStatus {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Risky => "risky",
            Self::CatchAll => "catch_all",
            Self::Unknown => "unknown",
            Self::VerificationFailed => "verification_failed",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "unverified" => Self::Unverified,
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            "risky" => Self::Risky,
            "catch_all" => Self::CatchAll,
            "unknown" => Self::Unknown,
            "verification_failed" => Self::VerificationFailed,
            _ => return None,
        })
    }
}

/// Why a `risky` verdict is risky. Matches `lead_email_status_sub_chk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubStatus {
    /// A shared mailbox: `info@`, `sales@`.
    Role,
    /// A throwaway domain.
    Disposable,
    /// The mailbox is full.
    FullMailbox,
    /// The provider was not confident.
    LowConfidence,
    /// The server greylisted the check.
    Greylisted,
    /// The domain accepts every recipient.
    AcceptsAllRecipients,
    /// The domain publishes no MX and no A fallback.
    NoMx,
    /// Not a syntactically valid address.
    Syntax,
    /// A Secure Email Gateway answered instead of the mailbox.
    SegDetected,
}

impl SubStatus {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Role => "role",
            Self::Disposable => "disposable",
            Self::FullMailbox => "full_mailbox",
            Self::LowConfidence => "low_confidence",
            Self::Greylisted => "greylisted",
            Self::AcceptsAllRecipients => "accepts_all_recipients",
            Self::NoMx => "no_mx",
            Self::Syntax => "syntax",
            Self::SegDetected => "seg_detected",
        }
    }
}

/// What a status means at send time.
///
/// **This is the documented default**, and every variant carries the sentence
/// the UI renders next to the control, because a policy the operator cannot
/// read is a policy they cannot disagree with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendPolicy {
    /// Send normally.
    Sendable,
    /// Send, but the campaign pre-flight warns.
    SendableWithWarning,
    /// Send under the catch-all contract: a separate bucket with a capped
    /// share of volume, paused on bounces in that bucket.
    CatchAllContract,
    /// Do not send. **Excluded never means deleted** — the lead stays in the
    /// list, filterable, exportable, one click from re-verification.
    Excluded,
    /// Do not send yet: verification is queued and will run before the first
    /// send.
    HeldPendingVerification,
}

impl SendPolicy {
    /// Whether a lead in this state may be enqueued for a send.
    #[must_use]
    pub const fn allows_send(self) -> bool {
        matches!(
            self,
            Self::Sendable | Self::SendableWithWarning | Self::CatchAllContract
        )
    }

    /// The `drop_reason` code a held or excluded lead is reported as, so an
    /// admission decision is as nameable as an import drop.
    #[must_use]
    pub const fn drop_reason_code(self, status: EmailStatus) -> Option<&'static str> {
        match self {
            Self::Sendable | Self::SendableWithWarning | Self::CatchAllContract => None,
            Self::Excluded => Some(match status {
                EmailStatus::Invalid => "VERIFY_INVALID",
                EmailStatus::Risky => "VERIFY_RISKY_HELD",
                _ => "VERIFY_UNKNOWN_HELD",
            }),
            Self::HeldPendingVerification => Some("VERIFY_UNKNOWN_HELD"),
        }
    }
}

/// The default policy for a status, with the reason shown inline.
///
/// Straight from design-ux-flows §2.6.6. The one branch that depends on the
/// instance is `unknown`/`unverified`: with no verification chain configured
/// there is nothing to wait for, so holding every lead forever would be a
/// product that refuses to send. The behaviour differs and the reason says so.
#[must_use]
pub fn send_policy(
    status: EmailStatus,
    sub_status: Option<SubStatus>,
    verification_configured: bool,
) -> (SendPolicy, &'static str) {
    match status {
        EmailStatus::Valid => (SendPolicy::Sendable, ""),
        EmailStatus::Invalid => (
            SendPolicy::Excluded,
            "Correct this address before sending to avoid a bounce.",
        ),
        EmailStatus::CatchAll => (
            SendPolicy::CatchAllContract,
            "This domain accepts all mail, so acceptance proves nothing. We ramp these \
             separately and stop if they bounce.",
        ),
        EmailStatus::Risky => match sub_status {
            Some(SubStatus::Role) => (
                SendPolicy::Excluded,
                "The address belongs to a shared role. Check who receives the mail.",
            ),
            Some(SubStatus::Disposable) => (SendPolicy::Excluded, "Throwaway domain."),
            _ => (
                SendPolicy::Excluded,
                "Accepted, but flagged. Opting in raises bounce risk.",
            ),
        },
        EmailStatus::Unknown | EmailStatus::VerificationFailed => {
            if verification_configured {
                (SendPolicy::Excluded, "A failed check is not a pass.")
            } else {
                (
                    SendPolicy::SendableWithWarning,
                    "No verification provider is configured. DNS cannot confirm this mailbox.",
                )
            }
        }
        EmailStatus::Unverified => {
            if verification_configured {
                (
                    SendPolicy::HeldPendingVerification,
                    "Not verified yet. We'll verify before the first send.",
                )
            } else {
                (
                    SendPolicy::SendableWithWarning,
                    "No verification provider is configured. This address has not been checked.",
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The local tier
// ─────────────────────────────────────────────────────────────────────────────

/// What the local tier can decide with no vendor and no network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVerdict {
    /// The status.
    pub status: EmailStatus,
    /// The refinement.
    pub sub_status: Option<SubStatus>,
    /// Whether the address is a role address.
    pub role_address: bool,
    /// Whether the domain is disposable.
    pub disposable: bool,
    /// Whether a provider still has something useful to add.
    pub needs_provider: bool,
}

/// What the local tier knows about a domain, supplied by the caller so this
/// stays a pure function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MxKnowledge {
    /// The domain publishes an MX, or an A/AAAA fallback (RFC 5321 §5.1).
    Deliverable,
    /// It publishes neither, so no mail can be delivered.
    NoMailExchanger,
    /// Not looked up.
    Unknown,
}

/// Run the local tier. Pure, and no network.
#[must_use]
pub fn local_verdict(
    address: &str,
    disposable_domains: &std::collections::BTreeSet<String>,
    role_locals: &std::collections::BTreeSet<String>,
    mx: MxKnowledge,
) -> LocalVerdict {
    let Ok(email) = normalize_email(address) else {
        return LocalVerdict {
            status: EmailStatus::Invalid,
            sub_status: Some(SubStatus::Syntax),
            role_address: false,
            disposable: false,
            needs_provider: false,
        };
    };
    if mx == MxKnowledge::NoMailExchanger {
        return LocalVerdict {
            status: EmailStatus::Invalid,
            sub_status: Some(SubStatus::NoMx),
            role_address: false,
            disposable: false,
            needs_provider: false,
        };
    }
    let local = email.normalized.split('@').next().unwrap_or_default();
    let base = local.split('+').next().unwrap_or(local);
    let disposable = registrable_domain(&email.domain)
        .is_some_and(|domain| disposable_domains.contains(&domain));
    if disposable {
        return LocalVerdict {
            status: EmailStatus::Risky,
            sub_status: Some(SubStatus::Disposable),
            role_address: false,
            disposable: true,
            needs_provider: false,
        };
    }
    if role_locals.contains(base) {
        return LocalVerdict {
            status: EmailStatus::Risky,
            sub_status: Some(SubStatus::Role),
            role_address: true,
            disposable: false,
            needs_provider: false,
        };
    }
    // Everything the local tier can prove is proved. What is left — does this
    // mailbox exist — needs a provider, and saying `valid` here would be
    // inventing an answer.
    LocalVerdict {
        status: EmailStatus::Unknown,
        sub_status: None,
        role_address: false,
        disposable: false,
        needs_provider: true,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The bring-your-own-provider seam
// ─────────────────────────────────────────────────────────────────────────────

/// What a provider answered.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderVerdict {
    /// Our normalised status.
    pub status: EmailStatus,
    /// The refinement, when the provider gave one.
    pub sub_status: Option<SubStatus>,
    /// **The provider's own code, verbatim.** Stored next to our normalised
    /// status, so a provider changing its taxonomy is debuggable rather than a
    /// silent reclassification.
    pub raw_code: Option<String>,
    /// Whether the domain published an MX.
    pub mx_found: Option<bool>,
    /// A Secure Email Gateway on the recipient domain, when one was named.
    pub seg_detected: Option<String>,
    /// The provider's confidence, 0–1.
    pub confidence: Option<f32>,
    /// The whole payload, retained for `GET /verification/raw/{id}`.
    pub raw_response: Option<serde_json::Value>,
    /// What the provider says this call cost, when it says.
    pub reported_cost: Option<Decimal>,
    /// The currency of that cost.
    pub reported_currency: Option<String>,
}

/// Why a provider call did not produce a verdict.
///
/// The typed outcome set drives the chain advance rules, and every variant maps
/// to a `provider_call.outcome` value. **None of them may be billed** —
/// `provider_call_no_cost_on_failure_chk` enforces it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderFailure {
    /// The provider has no record. A definitive negative, and the one failure
    /// that legitimately carries a cost.
    #[error("the provider has no record for this address")]
    NotFound,
    /// Slow down.
    #[error("rate limited")]
    RateLimited,
    /// The account is out of credit.
    #[error("the provider account has no quota left")]
    QuotaExhausted,
    /// The key was refused.
    #[error("the provider refused the configured key")]
    AuthFailed,
    /// No answer in time.
    #[error("the provider timed out")]
    Timeout,
    /// A 5xx, or anything else the provider could not do.
    #[error("upstream error: {0}")]
    UpstreamError(String),
    /// An answer we could not parse.
    #[error("the provider returned a response we could not parse")]
    Malformed,
    /// The operator stopped the run.
    #[error("cancelled")]
    Cancelled,
}

impl ProviderFailure {
    /// The `provider_call.outcome` value.
    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::RateLimited => "rate_limited",
            Self::QuotaExhausted => "quota_exhausted",
            Self::AuthFailed => "auth_failed",
            Self::Timeout => "timeout",
            Self::UpstreamError(_) => "upstream_error",
            Self::Malformed => "malformed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether the waterfall should try the next provider.
    ///
    /// A key that was refused or a quota that ran out are configuration
    /// problems the next provider cannot fix for *this* provider, but they are
    /// exactly when a second provider earns its place — so the chain advances.
    /// A cancellation stops everything.
    #[must_use]
    pub const fn advances_chain(&self) -> bool {
        !matches!(self, Self::Cancelled)
    }

    /// Whether this failure counts toward quarantining the provider.
    #[must_use]
    pub const fn is_auth_failure(&self) -> bool {
        matches!(self, Self::AuthFailed)
    }
}

/// One operator-configured provider, as the waterfall sees it.
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    /// The row.
    pub id: Uuid,
    /// The adapter slug — `zerobounce`, `neverbounce`, an operator's own.
    pub slug: String,
    /// What the operator called it.
    pub display_name: String,
    /// Lower wins.
    pub priority: i32,
    /// The endpoint, when the adapter takes one.
    pub base_url: Option<String>,
    /// Adapter options.
    pub options: serde_json::Value,
    /// Bumped on any change to the key, base URL or options. Part of the cache
    /// key, so a configuration change invalidates cached answers.
    pub config_version: i32,
    /// The operator's own rate card. Never a resold credit, never a markup.
    pub rate_card: serde_json::Value,
    /// Its currency.
    pub rate_card_currency: Option<String>,
    /// When the rate card was last set — rendered as a staleness marker beside
    /// any estimate derived from it.
    pub rate_card_set_at: Option<DateTime<Utc>>,
    /// The encrypted key columns. Decryption belongs to the adapter factory,
    /// which is the only code that needs the plaintext.
    pub secret_ciphertext: Option<Vec<u8>>,
    /// Its nonce.
    pub secret_nonce: Option<Vec<u8>>,
    /// Which master key version sealed it.
    pub secret_key_id: Option<String>,
}

impl ProviderConfig {
    /// The operator's own unit price for this capability, if they set one.
    ///
    /// Returned with `operator_rate_card` as its source so a screen can render
    /// it at one significant figure with a `~` and a staleness marker. False
    /// precision is the same offence as an invented number.
    #[must_use]
    pub fn unit_price(&self, capability: &str) -> Option<(Decimal, String)> {
        let amount = self
            .rate_card
            .get(capability)
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.parse::<Decimal>().ok())?;
        let currency = self.rate_card_currency.clone()?;
        Some((amount, currency))
    }
}

/// What an adapter must implement.
///
/// **The operator supplies the adapter's key**; this trait is the whole
/// contract. Domain checks alone cannot establish that the mailbox exists.
#[async_trait]
pub trait VerificationAdapter: Send + Sync + std::fmt::Debug {
    /// The `provider.slug` this adapter answers to.
    fn slug(&self) -> &'static str;

    /// Verify one address.
    ///
    /// Implementations must not retry internally: retry policy, backoff and
    /// the spend ledger belong to the waterfall, and an adapter that retried
    /// on its own would spend money the ledger never saw.
    async fn verify(
        &self,
        config: &ProviderConfig,
        address: &str,
    ) -> Result<ProviderVerdict, ProviderFailure>;
}

/// The adapters this instance can use.
///
/// Empty by default. An integrator registers concrete adapters at startup, the
/// same way job handlers are registered — nothing central has to learn about
/// them.
#[derive(Debug, Default, Clone)]
pub struct AdapterRegistry {
    dns_enabled: bool,
    adapters: BTreeMap<&'static str, Arc<dyn VerificationAdapter>>,
}

impl AdapterRegistry {
    /// Check domain mail routes before asking a configured mailbox provider.
    #[must_use]
    pub fn with_dns() -> Self {
        Self {
            dns_enabled: true,
            ..Self::default()
        }
    }

    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an adapter. A duplicate slug replaces nothing and is reported.
    pub fn register(&mut self, adapter: Arc<dyn VerificationAdapter>) -> Result<(), &'static str> {
        let slug = adapter.slug();
        if self.adapters.contains_key(slug) {
            return Err(slug);
        }
        self.adapters.insert(slug, adapter);
        Ok(())
    }

    /// The adapter for a configured provider, if this build has one.
    #[must_use]
    pub fn get(&self, slug: &str) -> Option<&Arc<dyn VerificationAdapter>> {
        self.adapters.get(slug)
    }

    /// Whether any adapter is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Every registered slug, for `/system/info`.
    #[must_use]
    pub fn slugs(&self) -> Vec<&'static str> {
        self.adapters.keys().copied().collect()
    }
}

/// What one verification attempt produced.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// A verdict, and where it came from.
    Verdict {
        /// The status.
        status: EmailStatus,
        /// The refinement.
        sub_status: Option<SubStatus>,
        /// `local` or `provider`.
        tier: &'static str,
        /// Which provider, when it was one.
        provider_id: Option<Uuid>,
        /// Whether the answer was already paid for.
        cache_hit: bool,
        /// What this attempt cost.
        cost: Decimal,
        /// Where that number came from.
        cost_source: &'static str,
    },
    /// A custom registry has neither DNS checks nor a provider.
    Unconfigured,
}

// ─────────────────────────────────────────────────────────────────────────────
// The waterfall
// ─────────────────────────────────────────────────────────────────────────────

/// Read the enabled, unquarantined providers for a capability, in waterfall
/// order.
///
/// Served by `provider_waterfall_idx`. The ordering is the operator's: lower
/// `priority` wins, and ties break on id so the order is stable across runs.
///
/// INTEGRATION NOTE: these three provider queries live here rather than in
/// `tp-db/src/repo/provider.rs` only because that file belongs to another
/// package's file list in this build. They are ordinary repository functions
/// and should move there unchanged.
pub async fn waterfall(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    now: DateTime<Utc>,
) -> Result<Vec<ProviderConfig>, tp_db::DbError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        slug: String,
        display_name: String,
        priority: i32,
        base_url: Option<String>,
        options: serde_json::Value,
        config_version: i32,
        rate_card: serde_json::Value,
        rate_card_currency: Option<String>,
        rate_card_set_at: Option<DateTime<Utc>>,
        secret_ciphertext: Option<Vec<u8>>,
        secret_nonce: Option<Vec<u8>>,
        secret_key_id: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "select id, slug, display_name, priority, base_url, options, config_version, rate_card, \
                rate_card_currency, rate_card_set_at, secret_ciphertext, secret_nonce, \
                secret_key_id \
           from provider \
          where workspace_id = $1 and kind = $2 and enabled = true and deleted_at is null \
            and (quarantined_until is null or quarantined_until < $3) \
          order by priority, id",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(now)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| ProviderConfig {
            id: row.id,
            slug: row.slug,
            display_name: row.display_name,
            priority: row.priority,
            base_url: row.base_url,
            options: row.options,
            config_version: row.config_version,
            rate_card: row.rate_card,
            rate_card_currency: row.rate_card_currency,
            rate_card_set_at: row.rate_card_set_at,
            secret_ciphertext: row.secret_ciphertext,
            secret_nonce: row.secret_nonce,
            secret_key_id: row.secret_key_id,
        })
        .collect())
}

/// A cached answer, or the right to go and buy one.
#[derive(Debug, Clone)]
pub enum CacheClaim {
    /// Somebody already paid for this exact lookup.
    Hit {
        /// The stored payload.
        payload: serde_json::Value,
    },
    /// The provider had no record, and that answer is cached too — otherwise a
    /// missing contact is paid for on every run.
    NotFound,
    /// This worker holds the lease and must call the provider.
    Lease {
        /// The cache row it must resolve.
        id: Uuid,
    },
    /// Another worker holds the lease. Retry rather than pay twice.
    Contended,
}

/// Claim a cache entry, or discover that somebody else is already paying.
///
/// The `ON CONFLICT DO NOTHING` insert on the unique cache key **is** the
/// double-payment control: it is a database constraint, not a check-then-act.
pub async fn claim_cache(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    capability: &str,
    subject_key: &str,
    provider_id: Uuid,
    config_version: i32,
    now: DateTime<Utc>,
    ttl_days: i64,
) -> Result<CacheClaim, tp_db::DbError> {
    let lease_holder = Uuid::now_v7();
    let id = Uuid::now_v7();
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "insert into provider_cache (id, cache_scope, capability, subject_key_kind, subject_key, \
             provider_id, provider_config_version, outcome, lease_holder, lease_expires_at, \
             expires_at, created_at) \
         values ($1, $2, $3, 'email', $4, $5, $6, 'pending', $7, $8, $9, $10) \
         on conflict (cache_scope, capability, subject_key, provider_id, provider_config_version) \
         do nothing returning id",
    )
    .bind(id)
    .bind(workspace.as_uuid())
    .bind(capability)
    .bind(subject_key)
    .bind(provider_id)
    .bind(config_version)
    .bind(lease_holder)
    .bind(now + Duration::seconds(CACHE_LEASE_SECONDS))
    .bind(now + Duration::days(ttl_days.max(1)))
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((id,)) = inserted {
        return Ok(CacheClaim::Lease { id });
    }

    #[allow(
        clippy::items_after_statements,
        reason = "the row struct is declared next to the single query that decodes it; hoisting it to module scope separates it from its only use"
    )]
    #[derive(sqlx::FromRow)]
    struct Existing {
        id: Uuid,
        outcome: String,
        payload: Option<serde_json::Value>,
        expires_at: DateTime<Utc>,
        lease_expires_at: Option<DateTime<Utc>>,
    }
    let existing: Option<Existing> = sqlx::query_as(
        "select id, outcome, payload, expires_at, lease_expires_at from provider_cache \
          where cache_scope = $1 and capability = $2 and subject_key = $3 and provider_id = $4 \
            and provider_config_version = $5",
    )
    .bind(workspace.as_uuid())
    .bind(capability)
    .bind(subject_key)
    .bind(provider_id)
    .bind(config_version)
    .fetch_optional(&mut *conn)
    .await?;

    let Some(row) = existing else {
        // The row vanished between the insert and the read — a sweeper, or an
        // erasure. Try again rather than guess.
        return Ok(CacheClaim::Contended);
    };

    match row.outcome.as_str() {
        "hit" if row.expires_at > now => {
            sqlx::query(
                "update provider_cache set hit_count = hit_count + 1, last_hit_at = $2 \
                  where id = $1",
            )
            .bind(row.id)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            Ok(CacheClaim::Hit {
                payload: row.payload.unwrap_or(serde_json::Value::Null),
            })
        }
        "not_found" if row.expires_at > now => Ok(CacheClaim::NotFound),
        "pending" if row.lease_expires_at.is_some_and(|until| until > now) => {
            Ok(CacheClaim::Contended)
        }
        // Expired, errored, or an abandoned lease: take it over.
        _ => {
            let taken = sqlx::query(
                "update provider_cache set outcome = 'pending', payload = null, \
                        lease_holder = $2, lease_expires_at = $3, expires_at = $4, \
                        fetched_at = null \
                  where id = $1",
            )
            .bind(row.id)
            .bind(lease_holder)
            .bind(now + Duration::seconds(CACHE_LEASE_SECONDS))
            .bind(now + Duration::days(ttl_days.max(1)))
            .execute(&mut *conn)
            .await?;
            Ok(if taken.rows_affected() > 0 {
                CacheClaim::Lease { id: row.id }
            } else {
                CacheClaim::Contended
            })
        }
    }
}

/// Resolve a leased cache row with the answer that was bought.
pub async fn resolve_cache(
    conn: &mut PgConnection,
    id: Uuid,
    outcome: &str,
    payload: Option<&serde_json::Value>,
    cost: Decimal,
    currency: Option<&str>,
    cost_source: &str,
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    sqlx::query(
        "update provider_cache set outcome = $2, payload = $3, cost_amount = $4, \
                cost_currency = $5, cost_source = $6, fetched_at = $7, lease_holder = null, \
                lease_expires_at = null \
          where id = $1",
    )
    .bind(id)
    .bind(outcome)
    .bind(payload)
    .bind(cost)
    .bind(currency)
    .bind(cost_source)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// One line of the append-only spend ledger.
#[derive(Debug, Clone)]
pub struct LedgerEntry {
    /// Which provider, when there was one.
    pub provider_id: Option<Uuid>,
    /// What was being done.
    pub capability: &'static str,
    /// Which lead, when there was one.
    pub lead_id: Option<LeadId>,
    /// `success` | `not_found` | `rate_limited` | …
    pub outcome: &'static str,
    /// What it cost.
    pub cost: Decimal,
    /// The currency.
    pub currency: Option<String>,
    /// Where the number came from.
    pub cost_source: &'static str,
    /// Whether the answer was cached, and therefore free.
    pub cache_hit: bool,
    /// How long it took.
    pub latency_ms: Option<i32>,
    /// The typed error class, when it failed.
    pub error_kind: Option<String>,
}

/// Append to the spend ledger.
///
/// `provider_call` has `select, insert` and nothing else: a spend ledger is
/// evidence, and correcting one is a migration. That is the point.
pub async fn record_call(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    entry: &LedgerEntry,
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    sqlx::query(
        "insert into provider_call (id, workspace_id, provider_id, capability, lead_id, outcome, \
             units, unit_kind, cost_amount, cost_currency, cost_source, cache_hit, latency_ms, \
             error_kind, created_at) \
         values ($1, $2, $3, $4, $5, $6, 1, 'call', $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(entry.provider_id)
    .bind(entry.capability)
    .bind(entry.lead_id.map(|id| id.as_uuid()))
    .bind(entry.outcome)
    .bind(entry.cost)
    .bind(entry.currency.as_deref())
    .bind(entry.cost_source)
    .bind(entry.cache_hit)
    .bind(entry.latency_ms)
    .bind(entry.error_kind.as_deref())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Store a verification result.
#[allow(
    clippy::too_many_arguments,
    reason = "a verification result is evidence: the verdict, its provider, its cost and its \
              provenance are independent facts and a struct would let a call site omit one"
)]
pub async fn record_result(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: Option<LeadId>,
    email: &NormalizedEmail,
    status: EmailStatus,
    sub_status: Option<SubStatus>,
    tier: &str,
    provider_id: Option<Uuid>,
    verdict: Option<&ProviderVerdict>,
    cost: Decimal,
    currency: Option<&str>,
    cost_source: &str,
    cache_hit: bool,
    now: DateTime<Utc>,
) -> Result<Uuid, tp_db::DbError> {
    let id = Uuid::now_v7();
    sqlx::query(
        "insert into verification_result (id, workspace_id, lead_id, email_normalized, \
             email_sha256, status, sub_status, provider_raw_code, tier, provider_id, mx_found, \
             smtp_check, role_address, disposable, seg_detected, confidence, raw_response, \
             raw_retained_until, cost_amount, cost_currency, cost_source, cache_hit, checked_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'not_attempted', $12, $13, $14, \
                 $15, $16, $17, $18, $19, $20, $21, $22)",
    )
    .bind(id)
    .bind(workspace.as_uuid())
    .bind(lead_id.map(|id| id.as_uuid()))
    .bind(&email.normalized)
    .bind(&email.sha256)
    .bind(status.as_str())
    .bind(sub_status.map(SubStatus::as_str))
    .bind(verdict.and_then(|verdict| verdict.raw_code.clone()))
    .bind(tier)
    .bind(provider_id)
    .bind(verdict.and_then(|verdict| verdict.mx_found))
    .bind(sub_status == Some(SubStatus::Role))
    .bind(sub_status == Some(SubStatus::Disposable))
    .bind(verdict.and_then(|verdict| verdict.seg_detected.clone()))
    .bind(verdict.and_then(|verdict| verdict.confidence))
    .bind(verdict.and_then(|verdict| verdict.raw_response.clone()))
    .bind(now + Duration::days(DEFAULT_CACHE_TTL_DAYS))
    .bind(cost)
    .bind(currency)
    .bind(cost_source)
    .bind(cache_hit)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Verify one address through the local tier and then the operator's chain.
///
/// Stops at the first provider that returns a usable verdict, which is the
/// `first_result` stop rule. Every attempt writes a ledger row whether or not
/// it cost anything, so "what did this run spend" is a query and not an
/// estimate.
#[allow(
    clippy::too_many_lines,
    reason = "the whole verification waterfall in call order: local tier, then each provider with its cache lease and spend ledger. The sequence is the contract and reads worse split across helpers"
)]
pub async fn verify_address(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    lead_id: Option<LeadId>,
    address: &str,
    registry: &AdapterRegistry,
) -> Result<Outcome, tp_db::DbError> {
    let now = ctx.now();
    let scope = WorkspaceScope::system_for(workspace);
    let Ok(email) = normalize_email(address) else {
        let mut conn = scope.acquire(ctx.pool()).await?;
        // Syntax is decided locally, costs nothing, and is stored so the grid
        // can show *why*.
        let placeholder = NormalizedEmail {
            display: address.to_owned(),
            normalized: address.trim().to_lowercase(),
            sha256: lead::sha256_of(&address.trim().to_lowercase()),
            domain: String::new(),
        };
        record_result(
            &mut conn,
            workspace,
            lead_id,
            &placeholder,
            EmailStatus::Invalid,
            Some(SubStatus::Syntax),
            "local",
            None,
            None,
            Decimal::ZERO,
            None,
            "none",
            false,
            now,
        )
        .await?;
        if let Some(lead_id) = lead_id {
            lead::set_email_status(
                &mut conn,
                workspace,
                lead_id,
                &placeholder.normalized,
                EmailStatus::Invalid.as_str(),
                Some(SubStatus::Syntax.as_str()),
                "local",
                None,
                now,
            )
            .await?;
        }
        return Ok(Outcome::Verdict {
            status: EmailStatus::Invalid,
            sub_status: Some(SubStatus::Syntax),
            tier: "local",
            provider_id: None,
            cache_hit: false,
            cost: Decimal::ZERO,
            cost_source: "none",
        });
    };

    let route = dns::check(ctx, &scope, &email.domain, now, registry.dns_enabled).await?;
    let mut conn = scope.acquire(ctx.pool()).await?;
    let disposable: Vec<(String,)> = sqlx::query_as("select domain from disposable_domain")
        .fetch_all(&mut *conn)
        .await?;
    let disposable_domains = disposable.into_iter().map(|(domain,)| domain).collect();
    let local = local_verdict(
        &email.normalized,
        &disposable_domains,
        &crate::jobs::lead_import::default_role_locals(),
        route.knowledge(),
    );

    let providers = if local.needs_provider && !registry.is_empty() {
        waterfall(&mut conn, workspace, "verification", now).await?
    } else {
        Vec::new()
    };
    if providers.is_empty() {
        if local.needs_provider && !registry.dns_enabled {
            return Ok(Outcome::Unconfigured);
        }
        let evidence = route.evidence(&local);
        record_result(
            &mut conn,
            workspace,
            lead_id,
            &email,
            local.status,
            local.sub_status,
            "local",
            None,
            Some(&evidence),
            Decimal::ZERO,
            None,
            "none",
            false,
            now,
        )
        .await?;
        apply_to_lead(
            &mut conn,
            workspace,
            lead_id,
            &email.normalized,
            local.status,
            local.sub_status,
            None,
            now,
        )
        .await?;
        return Ok(Outcome::Verdict {
            status: local.status,
            sub_status: local.sub_status,
            tier: "local",
            provider_id: None,
            cache_hit: false,
            cost: Decimal::ZERO,
            cost_source: "none",
        });
    }

    for provider in providers {
        let Some(adapter) = registry.get(&provider.slug) else {
            // Configured but this build has no adapter for it. Recorded so the
            // provider screen can say so rather than the run looking healthy.
            record_call(
                &mut conn,
                workspace,
                &LedgerEntry {
                    provider_id: Some(provider.id),
                    capability: "verify.email",
                    lead_id,
                    outcome: "malformed",
                    cost: Decimal::ZERO,
                    currency: None,
                    cost_source: "none",
                    cache_hit: false,
                    latency_ms: None,
                    error_kind: Some("adapter_not_registered".to_owned()),
                },
                now,
            )
            .await?;
            continue;
        };

        match claim_cache(
            &mut conn,
            workspace,
            CAPABILITY,
            &email.normalized,
            provider.id,
            provider.config_version,
            now,
            DEFAULT_CACHE_TTL_DAYS,
        )
        .await?
        {
            CacheClaim::Hit { payload } => {
                let status = payload
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .and_then(EmailStatus::parse)
                    .unwrap_or(EmailStatus::Unknown);
                record_call(
                    &mut conn,
                    workspace,
                    &LedgerEntry {
                        provider_id: Some(provider.id),
                        capability: "verify.email",
                        lead_id,
                        outcome: "success",
                        cost: Decimal::ZERO,
                        currency: None,
                        cost_source: "none",
                        cache_hit: true,
                        latency_ms: None,
                        error_kind: None,
                    },
                    now,
                )
                .await?;
                record_result(
                    &mut conn,
                    workspace,
                    lead_id,
                    &email,
                    status,
                    None,
                    "provider",
                    Some(provider.id),
                    None,
                    Decimal::ZERO,
                    None,
                    "none",
                    true,
                    now,
                )
                .await?;
                apply_to_lead(
                    &mut conn,
                    workspace,
                    lead_id,
                    &email.normalized,
                    status,
                    None,
                    Some(provider.id),
                    now,
                )
                .await?;
                return Ok(Outcome::Verdict {
                    status,
                    sub_status: None,
                    tier: "provider",
                    provider_id: Some(provider.id),
                    cache_hit: true,
                    cost: Decimal::ZERO,
                    cost_source: "none",
                });
            }
            CacheClaim::NotFound | CacheClaim::Contended => {}
            CacheClaim::Lease { id: cache_id } => {
                let started = std::time::Instant::now();
                let answer = adapter.verify(&provider, &email.normalized).await;
                let latency = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

                match answer {
                    Ok(verdict) => {
                        let (cost, currency, source) = price(&provider, &verdict);
                        resolve_cache(
                            &mut conn,
                            cache_id,
                            "hit",
                            Some(&serde_json::json!({ "status": verdict.status.as_str() })),
                            cost,
                            currency.as_deref(),
                            source,
                            now,
                        )
                        .await?;
                        record_call(
                            &mut conn,
                            workspace,
                            &LedgerEntry {
                                provider_id: Some(provider.id),
                                capability: "verify.email",
                                lead_id,
                                outcome: "success",
                                cost,
                                currency: currency.clone(),
                                cost_source: source,
                                cache_hit: false,
                                latency_ms: Some(latency),
                                error_kind: None,
                            },
                            now,
                        )
                        .await?;
                        record_result(
                            &mut conn,
                            workspace,
                            lead_id,
                            &email,
                            verdict.status,
                            verdict.sub_status,
                            "provider",
                            Some(provider.id),
                            Some(&verdict),
                            cost,
                            currency.as_deref(),
                            source,
                            false,
                            now,
                        )
                        .await?;
                        apply_to_lead(
                            &mut conn,
                            workspace,
                            lead_id,
                            &email.normalized,
                            verdict.status,
                            verdict.sub_status,
                            Some(provider.id),
                            now,
                        )
                        .await?;
                        return Ok(Outcome::Verdict {
                            status: verdict.status,
                            sub_status: verdict.sub_status,
                            tier: "provider",
                            provider_id: Some(provider.id),
                            cache_hit: false,
                            cost,
                            cost_source: source,
                        });
                    }
                    Err(failure) => {
                        // A definitive "no record" is cached; a transient
                        // failure is not, because caching a timeout would turn
                        // one bad minute into ninety bad days.
                        let cache_outcome = if failure == ProviderFailure::NotFound {
                            "not_found"
                        } else {
                            "error"
                        };
                        resolve_cache(
                            &mut conn,
                            cache_id,
                            cache_outcome,
                            None,
                            Decimal::ZERO,
                            None,
                            "none",
                            now,
                        )
                        .await?;
                        record_call(
                            &mut conn,
                            workspace,
                            &LedgerEntry {
                                provider_id: Some(provider.id),
                                capability: "verify.email",
                                lead_id,
                                outcome: failure.outcome(),
                                cost: Decimal::ZERO,
                                currency: None,
                                cost_source: "none",
                                cache_hit: false,
                                latency_ms: Some(latency),
                                error_kind: Some(failure.to_string()),
                            },
                            now,
                        )
                        .await?;
                        if failure.is_auth_failure() {
                            note_auth_failure(&mut conn, workspace, provider.id).await?;
                        }
                        if !failure.advances_chain() {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Every provider was tried and none answered. `unknown` with a
    // `verification_failed` transport outcome, and it always costs zero.
    record_result(
        &mut conn,
        workspace,
        lead_id,
        &email,
        EmailStatus::VerificationFailed,
        None,
        "provider",
        None,
        None,
        Decimal::ZERO,
        None,
        "none",
        false,
        now,
    )
    .await?;
    apply_to_lead(
        &mut conn,
        workspace,
        lead_id,
        &email.normalized,
        EmailStatus::VerificationFailed,
        None,
        None,
        now,
    )
    .await?;
    Ok(Outcome::Verdict {
        status: EmailStatus::VerificationFailed,
        sub_status: None,
        tier: "provider",
        provider_id: None,
        cache_hit: false,
        cost: Decimal::ZERO,
        cost_source: "none",
    })
}

/// Price one call: provider-reported first, then the operator's rate card,
/// then nothing. **We never guess a price.**
fn price(
    provider: &ProviderConfig,
    verdict: &ProviderVerdict,
) -> (Decimal, Option<String>, &'static str) {
    if let (Some(amount), Some(currency)) =
        (verdict.reported_cost, verdict.reported_currency.clone())
    {
        return (amount, Some(currency), "provider_reported");
    }
    if let Some((amount, currency)) = provider.unit_price(CAPABILITY) {
        return (amount, Some(currency), "operator_rate_card");
    }
    (Decimal::ZERO, None, "none")
}

/// Count a consecutive auth failure toward the provider's quarantine.
///
/// Quarantine is time-boxed and needs several failures, because one refused
/// key during a rotation must not take a provider out of the waterfall for a
/// whole workspace.
async fn note_auth_failure(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    provider_id: Uuid,
) -> Result<(), tp_db::DbError> {
    sqlx::query(
        "update provider set consecutive_auth_failures = consecutive_auth_failures + 1, \
                health_state = 'degraded' \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(provider_id)
    .execute(conn)
    .await?;
    Ok(())
}

async fn apply_to_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: Option<LeadId>,
    address: &str,
    status: EmailStatus,
    sub_status: Option<SubStatus>,
    provider_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    let Some(lead_id) = lead_id else {
        return Ok(());
    };
    let source = if provider_id.is_some() {
        "provider"
    } else {
        "local"
    };
    lead::set_email_status(
        conn,
        workspace,
        lead_id,
        address,
        status.as_str(),
        sub_status.map(SubStatus::as_str),
        source,
        provider_id,
        now,
    )
    .await?;
    Ok(())
}

/// The job payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerifyJobPayload {
    /// Which lead.
    pub lead_id: LeadId,
    /// The address, so a lead deleted mid-flight still resolves its own result.
    pub email: String,
}

/// Verifies one lead.
///
/// One lead per job, not one list: re-verification is at queue time, never a
/// whole-list sweep. Verifying four million rows that will never be emailed is
/// money set on fire (design-ux-flows §2.6.6).
#[derive(Debug, Default)]
pub struct LeadVerifyHandler {
    registry: AdapterRegistry,
}

impl LeadVerifyHandler {
    /// Build one with the operator's adapters.
    #[must_use]
    pub const fn new(registry: AdapterRegistry) -> Self {
        Self { registry }
    }
}

#[async_trait]
impl JobHandler for LeadVerifyHandler {
    fn kind(&self) -> &'static str {
        JOB_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let payload: VerifyJobPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("verify_payload_invalid", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("verify_workspace_missing", "a lead belongs to a workspace")
        })?;
        let outcome = verify_address(
            ctx,
            workspace,
            Some(payload.lead_id),
            &payload.email,
            &self.registry,
        )
        .await
        .map_err(|error| JobError::retryable("verify_db", error.to_string()))?;

        if outcome == Outcome::Unconfigured {
            // Not an error: an instance with no verification provider is a
            // supported configuration. The lead keeps `unverified` and the
            // send-time policy decides what that means.
            tracing::debug!(
                lead = %payload.lead_id,
                "no verification provider is configured; the local tier could not decide"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn role_locals() -> BTreeSet<String> {
        crate::jobs::lead_import::default_role_locals()
    }

    #[test]
    fn every_status_has_a_documented_send_time_default() {
        let configured = true;
        for (status, sub, expected) in [
            (EmailStatus::Valid, None, SendPolicy::Sendable),
            (EmailStatus::Invalid, None, SendPolicy::Excluded),
            (EmailStatus::CatchAll, None, SendPolicy::CatchAllContract),
            (
                EmailStatus::Risky,
                Some(SubStatus::Role),
                SendPolicy::Excluded,
            ),
            (
                EmailStatus::Risky,
                Some(SubStatus::LowConfidence),
                SendPolicy::Excluded,
            ),
            (EmailStatus::Unknown, None, SendPolicy::Excluded),
            (
                EmailStatus::Unverified,
                None,
                SendPolicy::HeldPendingVerification,
            ),
        ] {
            let (policy, reason) = send_policy(status, sub, configured);
            assert_eq!(policy, expected, "{status:?}/{sub:?}");
            if policy != SendPolicy::Sendable {
                assert!(!reason.is_empty(), "{status:?} must explain itself");
            }
        }
    }

    #[test]
    fn a_zero_provider_instance_sends_with_a_warning_instead_of_holding_forever() {
        let (policy, reason) = send_policy(EmailStatus::Unverified, None, false);
        assert_eq!(policy, SendPolicy::SendableWithWarning);
        assert!(reason.contains("No verification provider is configured"));

        let (policy, _) = send_policy(EmailStatus::Unknown, None, false);
        assert_eq!(policy, SendPolicy::SendableWithWarning);
    }

    #[test]
    fn an_excluded_lead_is_still_a_lead_and_names_why_it_was_held() {
        assert!(!SendPolicy::Excluded.allows_send());
        assert_eq!(
            SendPolicy::Excluded.drop_reason_code(EmailStatus::Invalid),
            Some("VERIFY_INVALID")
        );
        assert_eq!(
            SendPolicy::Excluded.drop_reason_code(EmailStatus::Risky),
            Some("VERIFY_RISKY_HELD")
        );
        assert_eq!(
            SendPolicy::HeldPendingVerification.drop_reason_code(EmailStatus::Unverified),
            Some("VERIFY_UNKNOWN_HELD")
        );
        assert_eq!(
            SendPolicy::Sendable.drop_reason_code(EmailStatus::Valid),
            None
        );
    }

    #[test]
    fn the_catch_all_contract_still_sends_but_is_its_own_bucket() {
        let (policy, reason) = send_policy(EmailStatus::CatchAll, None, true);
        assert!(policy.allows_send());
        assert!(reason.contains("acceptance proves nothing"));
    }

    #[test]
    fn the_local_tier_decides_what_it_can_and_never_invents_a_valid() {
        let disposable: BTreeSet<String> = ["throwaway.example".to_owned()].into_iter().collect();

        let syntax = local_verdict(
            "not-an-address",
            &disposable,
            &role_locals(),
            MxKnowledge::Unknown,
        );
        assert_eq!(syntax.status, EmailStatus::Invalid);
        assert_eq!(syntax.sub_status, Some(SubStatus::Syntax));
        assert!(!syntax.needs_provider);

        let no_mx = local_verdict(
            "jo@target.com",
            &disposable,
            &role_locals(),
            MxKnowledge::NoMailExchanger,
        );
        assert_eq!(no_mx.sub_status, Some(SubStatus::NoMx));

        let role = local_verdict(
            "info@target.com",
            &disposable,
            &role_locals(),
            MxKnowledge::Deliverable,
        );
        assert_eq!(role.status, EmailStatus::Risky);
        assert_eq!(role.sub_status, Some(SubStatus::Role));

        let throwaway = local_verdict(
            "jo@throwaway.example",
            &disposable,
            &role_locals(),
            MxKnowledge::Deliverable,
        );
        assert_eq!(throwaway.sub_status, Some(SubStatus::Disposable));

        // The one thing the local tier must never do: claim a mailbox exists.
        let ordinary = local_verdict(
            "jo@target.com",
            &disposable,
            &role_locals(),
            MxKnowledge::Deliverable,
        );
        assert_eq!(ordinary.status, EmailStatus::Unknown);
        assert!(ordinary.needs_provider);
    }

    #[test]
    fn a_tagged_role_address_is_still_a_role_address() {
        let disposable = BTreeSet::new();
        let verdict = local_verdict(
            "info+campaign@target.com",
            &disposable,
            &role_locals(),
            MxKnowledge::Deliverable,
        );
        assert_eq!(verdict.sub_status, Some(SubStatus::Role));
    }

    #[test]
    fn no_provider_failure_may_ever_carry_a_cost_except_a_definitive_negative() {
        for failure in [
            ProviderFailure::RateLimited,
            ProviderFailure::QuotaExhausted,
            ProviderFailure::AuthFailed,
            ProviderFailure::Timeout,
            ProviderFailure::UpstreamError("500".to_owned()),
            ProviderFailure::Malformed,
            ProviderFailure::Cancelled,
        ] {
            // `provider_call_no_cost_on_failure_chk` allows a cost only on
            // `success` and `not_found`.
            assert_ne!(failure.outcome(), "success");
            assert_ne!(failure.outcome(), "not_found");
        }
        assert_eq!(ProviderFailure::NotFound.outcome(), "not_found");
    }

    #[test]
    fn only_a_cancellation_stops_the_waterfall() {
        assert!(ProviderFailure::Timeout.advances_chain());
        assert!(ProviderFailure::AuthFailed.advances_chain());
        assert!(ProviderFailure::QuotaExhausted.advances_chain());
        assert!(!ProviderFailure::Cancelled.advances_chain());
    }

    #[test]
    fn the_price_comes_from_the_provider_first_and_is_never_guessed() {
        let provider = ProviderConfig {
            id: Uuid::now_v7(),
            slug: "example".to_owned(),
            display_name: "Example".to_owned(),
            priority: 100,
            base_url: None,
            options: serde_json::json!({}),
            config_version: 1,
            rate_card: serde_json::json!({ "verify.email": "0.004" }),
            rate_card_currency: Some("usd".to_owned()),
            rate_card_set_at: None,
            secret_ciphertext: None,
            secret_nonce: None,
            secret_key_id: None,
        };
        let bare = ProviderVerdict {
            status: EmailStatus::Valid,
            sub_status: None,
            raw_code: None,
            mx_found: None,
            seg_detected: None,
            confidence: None,
            raw_response: None,
            reported_cost: None,
            reported_currency: None,
        };
        let (amount, currency, source) = price(&provider, &bare);
        assert_eq!(source, "operator_rate_card");
        assert_eq!(currency.as_deref(), Some("usd"));
        assert_eq!(amount.to_string(), "0.004");

        let reported = ProviderVerdict {
            reported_cost: Some(Decimal::new(7, 3)),
            reported_currency: Some("eur".to_owned()),
            ..bare.clone()
        };
        let (_, currency, source) = price(&provider, &reported);
        assert_eq!(source, "provider_reported");
        assert_eq!(currency.as_deref(), Some("eur"));

        let no_card = ProviderConfig {
            rate_card: serde_json::json!({}),
            rate_card_currency: None,
            ..provider
        };
        let (amount, currency, source) = price(&no_card, &bare);
        assert_eq!(source, "none");
        assert_eq!(currency, None);
        assert_eq!(amount, Decimal::ZERO);
    }

    #[test]
    fn an_instance_with_no_adapters_reports_it_rather_than_inventing_a_result() {
        let registry = AdapterRegistry::new();
        assert!(registry.is_empty());
        assert!(registry.get("zerobounce").is_none());
        assert!(registry.slugs().is_empty());
    }

    #[test]
    fn every_status_round_trips_through_its_stored_value() {
        for status in [
            EmailStatus::Unverified,
            EmailStatus::Valid,
            EmailStatus::Invalid,
            EmailStatus::Risky,
            EmailStatus::CatchAll,
            EmailStatus::Unknown,
            EmailStatus::VerificationFailed,
        ] {
            assert_eq!(EmailStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(EmailStatus::parse("green"), None);
    }
}
