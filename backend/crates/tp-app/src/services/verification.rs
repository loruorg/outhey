//! Lead verification and the provider layer beneath it.
//!
//! DNS can determine whether a domain has a mail route. If the mailbox remains
//! unconfirmed, the result is `unknown`. A provider-only operation without a
//! configured provider returns `422 provider_unconfigured`.
//!
//! # The five statuses and what each one does at send time
//!
//! The whole point of a verification result is the decision it drives, so the
//! decision is a documented default rather than an emergent property of
//! whatever the sender happens to check. [`crate::jobs::lead_verify::send_policy`]
//! is the single source, [`status_policies`] is its operator-facing rendering,
//! and `GET /verification/policy` serves it:
//!
//! | Status | Default at send time |
//! |---|---|
//! | `valid` | **Send.** |
//! | `invalid` | **Excluded.** Sending here bounces, and bounces are the fastest way to lose a sending domain. |
//! | `catch_all` | **Send under the catch-all contract** — its own bucket, a capped share of volume, paused on bounces in that bucket. |
//! | `risky` | **Excluded.** Accepted but flagged; opting in raises bounce risk. |
//! | `unknown` | **Excluded** when a verification provider is configured — a failed check is not a pass. **Sendable with a warning** when none is, because holding every lead forever is a product that refuses to send. |
//!
//! `unverified` — never checked — is **held pending verification** on an
//! instance with a provider, and sendable with a warning on one without.
//! **Excluded never means deleted:** the lead stays in the list, filterable,
//! exportable and one click from re-verification.
//!
//! # Cost is recorded with its source and never guessed
//!
//! `provider_reported` (the vendor said) → `operator_rate_card` (the operator
//! typed a price, rendered with `~` and a staleness marker) → `none` (unit
//! counts only). [`pricing`] returns all three states explicitly so a screen
//! can never render an estimate as a fact, and [`ProviderPrice::observed`] is
//! measured from the spend ledger rather than from anybody's price list.
//!
//! [`pricing`]: VerificationService::pricing

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use sha2::{Digest as _, Sha256};
use tp_db::WorkspaceScope;
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::crypto::master::Keyring;
use tp_db::error::DbError;
use tp_db::repo::domain::SealedSecret;
use tp_db::repo::provider as tenant_repo;
use tp_db::repo::provider_batch::{self as batch_repo, ProviderBatchId, ProviderBatchUnitId};
use tp_db::repo::verification::{self as result_repo, VerificationResultId};
use tp_db::tx::scoped_transaction;
use tp_domain::ids::{LeadId, LeadListId, ProviderTenantId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::jobs::lead_verify::{
    self, AdapterRegistry, EmailStatus, Outcome, ProviderConfig, ProviderFailure, SendPolicy,
    SubStatus,
};

/// The capability every route in this module exercises.
pub const CAPABILITY: &str = "verify.email";

/// The `provider.kind` a verification provider is registered under.
pub const PROVIDER_KIND: &str = "verification";

/// The queue kind one lead's verification runs as.
pub const JOB_KIND: &str = lead_verify::JOB_KIND;

/// How long a batch keeps its per-lead unit rows.
///
/// The summary counts on the batch are kept forever; the unit rows are the
/// drill-down and are the bulk of the storage.
pub const UNIT_RETENTION_DAYS: i64 = 90;

/// How far back [`VerificationService::pricing`] measures observed spend.
pub const OBSERVED_SPEND_WINDOW_DAYS: i64 = 30;

/// The fewest `valid` assertions before a measured accuracy figure is reported.
///
/// Below this the number is withheld rather than rounded: one bounce out of
/// three checks is not a 33% error rate, it is no measurement at all.
pub const ACCURACY_SAMPLE_FLOOR: i64 = 100;

/// How many jobs are enqueued per round trip.
const ENQUEUE_CHUNK: usize = 1_000;

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Everything this service refuses, named.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such result, batch, provider or tenant in this workspace.
    #[error("not found")]
    NotFound,
    /// The local tier could not decide and there is nothing configured to ask.
    ///
    /// **Not an error in the instance**, and never a fabricated verdict: an
    /// instance with no verification provider is a supported configuration.
    #[error(
        "no verification provider is configured. Add one under \
         Settings → Providers → Verification with your own API key; this product ships none \
         and bills you for none."
    )]
    Unconfigured,
    /// This build has no adapter for a provider the operator configured.
    #[error(
        "this build registers no verification adapter for `{slug}`, so the configured key \
         cannot be used. Nothing was called and nothing was charged."
    )]
    NoAdapter {
        /// The configured slug.
        slug: String,
    },
    /// A key cannot be stored because the instance has no encryption keyring.
    #[error(
        "this instance has no encryption keyring, so a provider key cannot be stored. \
         Configure OUTHEY_ENCRYPTION_KEYS and restart."
    )]
    NoKeyring,
    /// Sealing or opening a secret failed.
    #[error("the provider key could not be sealed")]
    Crypto,
    /// The verbatim payload was deleted on the workspace's retention schedule.
    #[error("the verbatim provider response was retained until {retained_until} and is gone")]
    RawExpired {
        /// When it stopped being kept.
        retained_until: DateTime<Utc>,
    },
    /// There was never a verbatim payload: a local-tier verdict speaks to no
    /// provider.
    #[error("this verdict came from the local tier, which calls no provider and has no payload")]
    RawNeverStored,
    /// The address is not an address.
    #[error("`{0}` is not a syntactically valid email address")]
    InvalidEmail(String),
    /// The request named no leads this workspace can act on.
    #[error("nothing to verify: no lead in this workspace matched the request")]
    NothingToVerify,
    /// The request named more leads than one submission may carry.
    #[error("a single submission may carry at most {limit} leads; use a list or a segment")]
    TooManyLeads {
        /// The ceiling.
        limit: usize,
    },
    /// The batch is not in a state this transition is defined from.
    #[error("a batch in state `{state}` cannot be {action}")]
    InvalidState {
        /// Where it is.
        state: String,
        /// What was asked.
        action: &'static str,
    },
    /// A tenant still has mailboxes pointing at it.
    #[error("{mailboxes} mailbox(es) still authenticate through this tenant")]
    TenantInUse {
        /// How many.
        mailboxes: i64,
    },
    /// A privileged mechanism reached `connected` without an acknowledgement.
    #[error("this mechanism requires the blast radius to be acknowledged first")]
    BlastRadiusUnacknowledged,
}

impl VerificationError {
    /// Whether this is the "nothing is plugged in" case, which the API renders
    /// as `422 provider_unconfigured` rather than as a failure.
    #[must_use]
    pub const fn is_unconfigured(&self) -> bool {
        matches!(self, Self::Unconfigured | Self::NoAdapter { .. })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The documented send-time policy
// ─────────────────────────────────────────────────────────────────────────────

/// One status and what it does at send time, with the sentence a screen shows.
#[derive(Debug, Clone)]
pub struct StatusPolicy {
    /// The stored status.
    pub status: &'static str,
    /// The refinement this row is about, when it is about one.
    pub sub_status: Option<&'static str>,
    /// `sendable` | `sendable_with_warning` | `catch_all_contract` | `excluded`
    /// | `held_pending_verification`.
    pub policy: &'static str,
    /// Whether a lead in this state may be enqueued for a send.
    pub sends: bool,
    /// The `drop_reason` code a held or excluded lead is reported as.
    pub drop_reason_code: Option<&'static str>,
    /// Why, in words the operator reads next to the control.
    pub reason: String,
}

/// The name a [`SendPolicy`] is published under.
const fn policy_name(policy: SendPolicy) -> &'static str {
    match policy {
        SendPolicy::Sendable => "sendable",
        SendPolicy::SendableWithWarning => "sendable_with_warning",
        SendPolicy::CatchAllContract => "catch_all_contract",
        SendPolicy::Excluded => "excluded",
        SendPolicy::HeldPendingVerification => "held_pending_verification",
    }
}

/// Every status, its default at send time, and why.
///
/// `verification_configured` changes exactly one thing — what `unknown` and
/// `unverified` mean — and the reason string says so, because a behaviour that
/// depends on the instance and does not admit it is a behaviour nobody can
/// reason about.
#[must_use]
pub fn status_policies(verification_configured: bool) -> Vec<StatusPolicy> {
    let cases: [(EmailStatus, Option<SubStatus>); 8] = [
        (EmailStatus::Valid, None),
        (EmailStatus::Invalid, None),
        (EmailStatus::CatchAll, None),
        (EmailStatus::Risky, None),
        (EmailStatus::Risky, Some(SubStatus::Role)),
        (EmailStatus::Risky, Some(SubStatus::Disposable)),
        (EmailStatus::Unknown, None),
        (EmailStatus::Unverified, None),
    ];
    cases
        .into_iter()
        .map(|(status, sub)| {
            let (policy, reason) = lead_verify::send_policy(status, sub, verification_configured);
            let rendered = if reason.is_empty() {
                "The mailbox exists. Nothing about this address holds the send back.".to_owned()
            } else {
                reason.to_owned()
            };
            StatusPolicy {
                status: status.as_str(),
                sub_status: sub.map(SubStatus::as_str),
                policy: policy_name(policy),
                sends: policy.allows_send(),
                drop_reason_code: policy.drop_reason_code(status),
                reason: rendered,
            }
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Request and response shapes
// ─────────────────────────────────────────────────────────────────────────────

/// What one synchronous check produced.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    /// The stored evidence row.
    pub result: result_repo::VerificationResultRow,
    /// What this call cost. Zero on a cache hit and on every failure.
    pub cost: Decimal,
    /// Where that number came from.
    pub cost_source: &'static str,
    /// Whether the answer was already paid for.
    pub cache_hit: bool,
    /// The default this status carries at send time, resolved for this
    /// instance's configuration.
    pub policy: StatusPolicy,
}

/// Which leads a submission runs over.
#[derive(Debug, Clone)]
pub enum BatchScope {
    /// An explicit list of leads.
    Leads(Vec<LeadId>),
    /// Every live lead on a list.
    List(LeadListId),
    /// Addresses, resolved to the leads that hold them. Addresses with no lead
    /// are reported back as unmatched rather than invented.
    Emails(Vec<String>),
}

impl BatchScope {
    /// The `provider_batch.scope_mode` this scope stores as.
    const fn scope_mode(&self) -> &'static str {
        match self {
            // "Re-verify what is missing or stale" is the default scope for a
            // list. Never "all": verifying four million rows that will never be
            // emailed is money set on fire.
            Self::List(_) => "stale_or_missing",
            Self::Leads(_) | Self::Emails(_) => "selected_rows",
        }
    }
}

/// A submission, as the API hands it over.
#[derive(Debug, Clone)]
pub struct SubmitBatch {
    /// What to run over.
    pub scope: BatchScope,
    /// The operator's ceiling for this run.
    pub budget_cap_amount: Option<Decimal>,
    /// Its currency.
    pub budget_cap_currency: Option<String>,
    /// `warn` | `pause` | `stop`.
    pub on_budget_cap: String,
    /// Who asked.
    pub actor: Option<UserId>,
}

/// What a submission produced.
#[derive(Debug, Clone)]
pub struct BatchSubmission {
    /// The batch row.
    pub batch: batch_repo::ProviderBatchRow,
    /// How many units were materialised.
    pub units: u64,
    /// How many jobs were enqueued. Lower than `units` when a lead has no
    /// address to check.
    pub enqueued: usize,
    /// Addresses in the request that matched no lead here. Reported, never
    /// silently dropped and never turned into a lead.
    pub unmatched_emails: Vec<String>,
    /// Whether anything is configured to answer the calls this batch will make.
    /// `false` means the local tier will run and everything it cannot decide
    /// will come back `unknown`.
    pub provider_configured: bool,
}

/// What one call to a provider is expected to cost, and what it has cost.
#[derive(Debug, Clone)]
pub struct ProviderPrice {
    /// The provider row.
    pub provider_id: Uuid,
    /// Its adapter slug.
    pub slug: String,
    /// What the operator called it.
    pub display_name: String,
    /// Whether it is in the waterfall.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// Whether a key is configured at all.
    pub has_secret: bool,
    /// Whether this build can actually call it.
    pub adapter_available: bool,
    /// The operator's own price for one `verify.email` call, when they set one.
    pub unit_price: Option<Decimal>,
    /// Its currency.
    pub currency: Option<String>,
    /// `operator_rate_card` when a price is set, `none` when it is not.
    /// **Never** a price this product invented.
    pub price_source: &'static str,
    /// When the rate card was last set. A screen renders this as a staleness
    /// marker beside the estimate.
    pub rate_card_set_at: Option<DateTime<Utc>>,
    /// What this provider has actually been billed for in the window, from the
    /// spend ledger. Measured, not projected.
    pub observed: Vec<ObservedSpend>,
}

/// Measured spend for one provider in one currency.
#[derive(Debug, Clone)]
pub struct ObservedSpend {
    /// The currency, or `None` when the calls recorded unit counts only.
    pub currency: Option<String>,
    /// The summed amount.
    pub amount: Decimal,
    /// How many calls.
    pub calls: i64,
    /// How many of those were free because the answer was cached.
    pub cached_calls: i64,
}

/// What a provider test found.
#[derive(Debug, Clone)]
pub struct TestOutcome {
    /// Whether the provider answered.
    pub ok: bool,
    /// How long it took. `None` when nothing was dialled — a test that made no
    /// call has no latency, and reporting one would be a fabricated metric.
    pub latency_ms: Option<i64>,
    /// Whether a call was actually made. `false` means the answer below is
    /// about configuration, not about the vendor.
    pub called: bool,
    /// What went wrong, verbatim where the adapter gave a message.
    pub error: Option<String>,
}

/// One provider's measured accuracy on this instance.
#[derive(Debug, Clone)]
pub struct MeasuredAccuracy {
    /// The provider.
    pub provider_id: Uuid,
    /// How many `valid` verdicts it gave in the window.
    pub asserted_valid: i64,
    /// How many of those a hard bounce later contradicted.
    pub falsified: i64,
    /// The soonest a contradiction arrived, in whole days.
    pub soonest_falsification_days: Option<i32>,
    /// `false` when the sample is below [`ACCURACY_SAMPLE_FLOOR`], in which case
    /// a caller must render "not enough data" and **not** a percentage.
    pub above_sample_floor: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// The service
// ─────────────────────────────────────────────────────────────────────────────

/// Verification, the provider registry, and the tenant credentials beneath it.
#[derive(Debug, Clone)]
pub struct VerificationService {
    ctx: AppCtx,
    adapters: AdapterRegistry,
}

impl VerificationService {
    /// Enable the same domain checks as the worker.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self {
            ctx,
            adapters: AdapterRegistry::with_dns(),
        }
    }

    /// Bind the service with an integrator's adapters.
    #[must_use]
    pub fn with_adapters(ctx: AppCtx, adapters: AdapterRegistry) -> Self {
        Self { ctx, adapters }
    }

    /// The adapter slugs this build can call.
    #[must_use]
    pub fn adapter_slugs(&self) -> Vec<&'static str> {
        self.adapters.slugs()
    }

    fn keyring(&self) -> Result<Arc<Keyring>, VerificationError> {
        self.ctx
            .keyring()
            .cloned()
            .ok_or(VerificationError::NoKeyring)
    }

    // ── Checking ────────────────────────────────────────────────────────────

    /// Verify one address now.
    ///
    /// Runs the local tier and then the operator's waterfall, stores the
    /// evidence, and hands back the stored row rather than an in-memory verdict
    /// — what the caller sees is what was written, which is the only version
    /// that can be argued with later.
    pub async fn check(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        lead_id: Option<LeadId>,
        address: &str,
    ) -> Result<CheckOutcome, VerificationError> {
        let trimmed = address.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 320 {
            return Err(VerificationError::InvalidEmail(trimmed.to_owned()));
        }

        if let Some(id) = lead_id {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            let row = tp_db::repo::lead::find(&mut conn, workspace, id)
                .await?
                .ok_or(VerificationError::NotFound)?;
            let expected = normalized_hash(trimmed);
            if row.deleted_at.is_some() || row.email_sha256.as_deref() != Some(expected.as_slice())
            {
                return Err(VerificationError::NotFound);
            }
        }

        let outcome =
            lead_verify::verify_address(&self.ctx, workspace, lead_id, trimmed, &self.adapters)
                .await?;

        let (cost, cost_source, cache_hit) = match outcome {
            Outcome::Unconfigured => return Err(VerificationError::Unconfigured),
            Outcome::Verdict {
                cost,
                cost_source,
                cache_hit,
                ..
            } => (cost, cost_source, cache_hit),
        };

        // The hash rather than the text, so this still resolves after an
        // erasure has cleared the plaintext column.
        let hash = normalized_hash(trimmed);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let result = result_repo::latest_for_email(&mut conn, workspace, &hash)
            .await?
            .ok_or(VerificationError::NotFound)?;
        let configured = self.has_usable_provider(&mut conn, workspace).await?;
        drop(conn);

        let policy = policy_for(&result, configured);
        Ok(CheckOutcome {
            result,
            cost,
            cost_source,
            cache_hit,
            policy,
        })
    }

    /// A page of stored results.
    pub async fn list_results(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &result_repo::ResultFilter,
        after: Option<(DateTime<Utc>, VerificationResultId)>,
        ascending: bool,
        limit: i64,
    ) -> Result<Vec<result_repo::VerificationResultRow>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(result_repo::list(&mut conn, workspace, filter, after, ascending, limit).await?)
    }

    /// One stored result.
    pub async fn find_result(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: VerificationResultId,
    ) -> Result<result_repo::VerificationResultRow, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        result_repo::find(&mut conn, workspace, id)
            .await?
            .ok_or(VerificationError::NotFound)
    }

    /// The verbatim provider payload behind one result.
    ///
    /// Three distinct answers, because collapsing them would hide which one it
    /// is: the payload, "retention deleted it and here is when", and "there was
    /// never one because this verdict came from the local tier".
    pub async fn raw_payload(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: VerificationResultId,
    ) -> Result<serde_json::Value, VerificationError> {
        let now = self.ctx.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        match result_repo::raw_payload(&mut conn, workspace, id, now).await? {
            None => Err(VerificationError::NotFound),
            Some(result_repo::RawPayload::Present(payload)) => Ok(payload),
            Some(result_repo::RawPayload::NeverStored) => Err(VerificationError::RawNeverStored),
            Some(result_repo::RawPayload::Expired { retained_until }) => {
                Err(VerificationError::RawExpired { retained_until })
            }
        }
    }

    /// Per-status counts over a window.
    pub async fn counts_by_status(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<(String, i64)>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(result_repo::counts_by_status(&mut conn, workspace, since).await?)
    }

    /// Per-provider measured accuracy, with the sample floor applied.
    pub async fn accuracy(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        window_days: i64,
    ) -> Result<Vec<MeasuredAccuracy>, VerificationError> {
        let since = self.ctx.now() - Duration::days(window_days.clamp(1, 3_650));
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = result_repo::provider_accuracy(&mut conn, workspace, since).await?;
        Ok(rows
            .into_iter()
            .map(|row| MeasuredAccuracy {
                provider_id: row.provider_id,
                asserted_valid: row.asserted_valid,
                falsified: row.falsified,
                soonest_falsification_days: row.min_days_to_falsification,
                above_sample_floor: row.asserted_valid >= ACCURACY_SAMPLE_FLOOR,
            })
            .collect())
    }

    /// Verification spend over a window, split by currency.
    pub async fn spend(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        window_days: i64,
    ) -> Result<Vec<result_repo::SpendByCurrencyRow>, VerificationError> {
        let since = self.ctx.now() - Duration::days(window_days.clamp(1, 3_650));
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(result_repo::spend_since(&mut conn, workspace, since).await?)
    }

    // ── Batches ─────────────────────────────────────────────────────────────

    /// Submit a verification run.
    ///
    /// The batch, its units and its queue jobs land in one transaction: a batch
    /// that exists with no jobs would sit at zero forever, and jobs that exist
    /// with no batch would spend money nothing accounts for.
    pub async fn submit_batch(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: SubmitBatch,
    ) -> Result<BatchSubmission, VerificationError> {
        let now = self.ctx.now();
        let scope_mode = request.scope.scope_mode().to_owned();
        let batch_id = ProviderBatchId::new();
        let request = Arc::new(request);

        let outcome: Result<BatchSubmission, VerificationError> =
            match scoped_transaction(self.ctx.pool(), scope, move |conn| {
                let request = Arc::clone(&request);
                let scope_mode = scope_mode.clone();
                Box::pin(async move {
                    let (lead_ids, unmatched) =
                        resolve_scope(conn, workspace, &request.scope).await?;
                    if lead_ids.len() > batch_repo::MAX_UNITS_PER_REQUEST {
                        // Carried out through the sentinel below: a `DbError`
                        // is the only error this closure may return, and the
                        // caller wants a `422` naming the ceiling.
                        return Err(DbError::Conflict {
                            constraint: "verify_too_many_leads".to_owned(),
                        });
                    }
                    if lead_ids.is_empty() {
                        return Err(DbError::Conflict {
                            constraint: "verify_nothing_to_verify".to_owned(),
                        });
                    }

                    let providers =
                        lead_verify::waterfall(conn, workspace, PROVIDER_KIND, now).await?;
                    let plan = plan_document(&providers, lead_ids.len(), &unmatched);
                    let (cost_min, cost_max, cost_source) = project_cost(&providers, &lead_ids);

                    let new = batch_repo::NewProviderBatch {
                        id: batch_id,
                        workspace_id: workspace,
                        kind: "verify".to_owned(),
                        capability: Some(CAPABILITY.to_owned()),
                        lead_list_id: match request.scope {
                            BatchScope::List(id) => Some(id),
                            BatchScope::Leads(_) | BatchScope::Emails(_) => None,
                        },
                        import_batch_id: None,
                        scope_mode: scope_mode.clone(),
                        plan,
                        projected_calls_min: i64::try_from(lead_ids.len()).ok(),
                        projected_calls_max: i64::try_from(lead_ids.len()).ok(),
                        projected_cost_min: cost_min,
                        projected_cost_max: cost_max,
                        projected_cost_source: cost_source.to_owned(),
                        budget_cap_amount: request.budget_cap_amount,
                        budget_cap_currency: request.budget_cap_currency.clone(),
                        on_budget_cap: request.on_budget_cap.clone(),
                        // Queued, and confirmed in the same breath: the caller
                        // already saw the projection on the endpoint's
                        // documented response and asked for the run.
                        state: "queued".to_owned(),
                        confirmed_at: Some(now),
                        created_by_user_id: request.actor,
                        units_retained_until: Some(now + Duration::days(UNIT_RETENTION_DAYS)),
                    };
                    let batch = batch_repo::insert_batch(conn, &new, now).await?;
                    let units =
                        batch_repo::insert_units(conn, workspace, batch_id, &lead_ids, now).await?;

                    let addresses =
                        batch_repo::lead_emails_for_ids(conn, workspace, &lead_ids).await?;
                    let enqueued = enqueue_verifications(conn, workspace, &addresses, now).await?;

                    Ok(BatchSubmission {
                        batch,
                        units,
                        enqueued,
                        unmatched_emails: unmatched,
                        provider_configured: !providers.is_empty(),
                    })
                })
            })
            .await
            {
                Ok(submission) => Ok(submission),
                Err(DbError::Conflict { constraint }) if constraint == "verify_too_many_leads" => {
                    Err(VerificationError::TooManyLeads {
                        limit: batch_repo::MAX_UNITS_PER_REQUEST,
                    })
                }
                Err(DbError::Conflict { constraint })
                    if constraint == "verify_nothing_to_verify" =>
                {
                    Err(VerificationError::NothingToVerify)
                }
                Err(error) => Err(VerificationError::Db(error)),
            };

        outcome
    }

    /// One batch, brought up to date from the evidence before it is returned.
    ///
    /// Reconciling on read rather than trusting a worker to have written its own
    /// bookkeeping is what stops a batch claiming an answer that never happened.
    pub async fn batch(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ProviderBatchId,
    ) -> Result<(batch_repo::ProviderBatchRow, Vec<(String, i64)>), VerificationError> {
        let now = self.ctx.now();
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move { batch_repo::reconcile(conn, workspace, id, now).await })
        })
        .await?
        .ok_or(VerificationError::NotFound)?;

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let counts = batch_repo::unit_counts(&mut conn, workspace, id).await?;
        Ok((row, counts))
    }

    /// A page of batches.
    pub async fn list_batches(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        state: Option<&str>,
        after: Option<(DateTime<Utc>, ProviderBatchId)>,
        ascending: bool,
        limit: i64,
    ) -> Result<Vec<batch_repo::ProviderBatchRow>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(batch_repo::list_batches(
            &mut conn,
            workspace,
            Some("verify"),
            state,
            after,
            ascending,
            limit,
        )
        .await?)
    }

    /// A page of a batch's units — the "show me the 158 that failed" drill-down.
    pub async fn list_units(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ProviderBatchId,
        state: Option<&str>,
        after: Option<ProviderBatchUnitId>,
        ascending: bool,
        limit: i64,
    ) -> Result<Vec<batch_repo::ProviderBatchUnitRow>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(
            batch_repo::list_units(&mut conn, workspace, batch, state, after, ascending, limit)
                .await?,
        )
    }

    /// Cancel a batch and every unit that has not answered yet.
    ///
    /// Units already answered keep their outcome and their cost: the money was
    /// spent, and a cancelled run that reported zero spend would be a lie.
    pub async fn cancel_batch(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ProviderBatchId,
    ) -> Result<batch_repo::ProviderBatchRow, VerificationError> {
        let now = self.ctx.now();
        let existing = {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            batch_repo::find_batch(&mut conn, workspace, id)
                .await?
                .ok_or(VerificationError::NotFound)?
        };
        if matches!(
            existing.state.as_str(),
            "completed" | "cancelled" | "failed"
        ) {
            return Err(VerificationError::InvalidState {
                state: existing.state,
                action: "cancelled",
            });
        }

        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                batch_repo::cancel_pending_units(conn, workspace, id, now).await?;
                batch_repo::set_batch_state(
                    conn,
                    workspace,
                    id,
                    "cancelled",
                    &[
                        "planned",
                        "awaiting_confirmation",
                        "queued",
                        "running",
                        "paused",
                    ],
                    Some("cancelled_by_operator"),
                    now,
                )
                .await
            })
        })
        .await?
        .ok_or(VerificationError::NotFound)?;
        Ok(row)
    }

    // ── The provider registry ───────────────────────────────────────────────

    /// A page of configured providers. **Never any key material.**
    pub async fn list_providers(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: Option<&str>,
        after: Option<(String, Uuid)>,
        ascending: bool,
        limit: i64,
    ) -> Result<Vec<batch_repo::ProviderRow>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(batch_repo::list_providers(&mut conn, workspace, kind, after, ascending, limit).await?)
    }

    /// One provider by `(kind, slug)`.
    pub async fn find_provider(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        slug: &str,
    ) -> Result<batch_repo::ProviderRow, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        batch_repo::find_provider(&mut conn, workspace, kind, slug)
            .await?
            .ok_or(VerificationError::NotFound)
    }

    /// Create or update a provider, sealing the key if one was supplied.
    ///
    /// The plaintext key exists in this process for the length of one `seal`
    /// call and is never written anywhere but the sealed columns. It is not
    /// returned, not logged, and not recoverable through any endpoint: a key
    /// the operator has lost is re-pasted, not read back.
    pub async fn put_provider(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        config: batch_repo::ProviderConfigInput,
        api_key: Option<&str>,
    ) -> Result<batch_repo::ProviderRow, VerificationError> {
        let now = self.ctx.now();
        let keyring = if api_key.is_some() {
            Some(self.keyring()?)
        } else {
            None
        };
        let config = Arc::new(config);
        let api_key = api_key.map(str::to_owned).map(Arc::new);

        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let config = Arc::clone(&config);
            let api_key = api_key.clone();
            let keyring = keyring.clone();
            Box::pin(async move {
                let row = batch_repo::upsert_provider(conn, &config, now).await?;
                if let (Some(secret), Some(keyring)) = (api_key, keyring) {
                    let aad = Aad::for_row(workspace.as_uuid(), "provider", "secret", row.id);
                    let envelope =
                        Envelope::seal(&keyring, dek::PROVIDER_SECRET, &aad, secret.as_bytes())
                            .map_err(|error| DbError::Crypto(error.to_string()))?;
                    batch_repo::set_provider_secret(conn, workspace, row.id, &envelope, now)
                        .await?;
                    return batch_repo::find_provider(conn, workspace, &config.kind, &config.slug)
                        .await?
                        .ok_or(DbError::NotFound { entity: "provider" });
                }
                Ok(row)
            })
        })
        .await?;
        Ok(row)
    }

    /// Retire a provider.
    pub async fn delete_provider(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        slug: &str,
    ) -> Result<(), VerificationError> {
        let now = self.ctx.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if batch_repo::soft_delete_provider(&mut conn, workspace, kind, slug, now).await? {
            Ok(())
        } else {
            Err(VerificationError::NotFound)
        }
    }

    /// Dial a provider once and record what happened.
    ///
    /// **A test costs one unit** when a call is actually made — this product
    /// does not have a free health endpoint at somebody else's vendor, and
    /// pretending otherwise would understate what an operator spends. When
    /// nothing is dialled — no key, or no adapter in this build — the outcome
    /// says so with `called: false` and reports no latency, because a latency
    /// for a call that never happened is a fabricated metric.
    #[allow(
        clippy::too_many_lines,
        reason = "one probe in call order: read the row, find the adapter, hand over the sealed \
                  key, dial once, then write the health row and the spend ledger together. \
                  Splitting it would separate the call from the ledger entry that proves it \
                  happened, which is the pairing the whole function exists to keep."
    )]
    pub async fn test_provider(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        slug: &str,
        probe_address: &str,
    ) -> Result<TestOutcome, VerificationError> {
        let now = self.ctx.now();
        let row = self.find_provider(scope, workspace, kind, slug).await?;
        if !row.has_secret {
            return Err(VerificationError::Unconfigured);
        }
        let Some(adapter) = self.adapters.get(&row.slug).cloned() else {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            batch_repo::record_provider_health(
                &mut conn,
                workspace,
                row.id,
                "unknown",
                Some(&serde_json::json!({
                    "reason": "adapter_not_registered",
                    "slug": row.slug,
                })),
                now,
            )
            .await?;
            return Ok(TestOutcome {
                ok: false,
                latency_ms: None,
                called: false,
                error: Some(
                    VerificationError::NoAdapter {
                        slug: row.slug.clone(),
                    }
                    .to_string(),
                ),
            });
        };

        let sealed = {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            batch_repo::provider_secret(&mut conn, workspace, row.id).await?
        };
        let Some((ciphertext, nonce, key_id, _alg)) = sealed else {
            return Err(VerificationError::Unconfigured);
        };
        let config = ProviderConfig {
            id: row.id,
            slug: row.slug.clone(),
            display_name: row.display_name.clone(),
            priority: row.priority,
            base_url: row.base_url.clone(),
            options: row.options.clone(),
            config_version: row.config_version,
            rate_card: row.rate_card.clone(),
            rate_card_currency: row.rate_card_currency.clone(),
            rate_card_set_at: row.rate_card_set_at,
            // Handed over sealed. Decryption belongs to the adapter factory,
            // which is the only code that needs the plaintext, and this service
            // therefore never holds a provider key in memory.
            secret_ciphertext: Some(ciphertext),
            secret_nonce: Some(nonce),
            secret_key_id: Some(key_id),
        };

        let started = std::time::Instant::now();
        let answer = adapter.verify(&config, probe_address).await;
        let latency = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

        let (health, outcome, ledger_outcome, error) = match &answer {
            Ok(_) => ("ok", true, "success", None),
            Err(ProviderFailure::NotFound) => ("ok", true, "not_found", None),
            Err(failure) => (
                if failure.is_auth_failure() {
                    "failing"
                } else {
                    "degraded"
                },
                false,
                failure.outcome(),
                Some(failure.to_string()),
            ),
        };

        let detail = serde_json::json!({
            "probe": probe_address,
            "latency_ms": latency,
            "outcome": ledger_outcome,
        });
        let cost = answer.as_ref().ok().map_or(Decimal::ZERO, |verdict| {
            verdict.reported_cost.unwrap_or(Decimal::ZERO)
        });
        let currency = answer
            .as_ref()
            .ok()
            .and_then(|verdict| verdict.reported_currency.clone());

        let provider_id = row.id;
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let detail = detail.clone();
            let currency = currency.clone();
            let error_kind = error.clone();
            Box::pin(async move {
                batch_repo::record_provider_health(
                    conn,
                    workspace,
                    config_id_of(&detail).unwrap_or(provider_id),
                    health,
                    Some(&detail),
                    now,
                )
                .await?;
                lead_verify::record_call(
                    conn,
                    workspace,
                    &lead_verify::LedgerEntry {
                        provider_id: Some(provider_id),
                        capability: CAPABILITY,
                        lead_id: None,
                        outcome: ledger_outcome,
                        cost,
                        currency,
                        cost_source: if cost.is_zero() {
                            "none"
                        } else {
                            "provider_reported"
                        },
                        cache_hit: false,
                        latency_ms: i32::try_from(latency).ok(),
                        error_kind,
                    },
                    now,
                )
                .await
            })
        })
        .await?;

        Ok(TestOutcome {
            ok: outcome,
            latency_ms: Some(latency),
            called: true,
            error: match &answer {
                Ok(_) => None,
                Err(failure) => Some(failure.to_string()),
            },
        })
    }

    /// What a `verify.email` call costs, per configured provider.
    ///
    /// Three separate facts, never merged: the operator's own rate card with the
    /// date they set it, whether this build can actually call the provider, and
    /// what the spend ledger says has already been paid. A provider with no rate
    /// card reports `price_source: "none"` and no number at all.
    pub async fn pricing(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Vec<ProviderPrice>, VerificationError> {
        let since = self.ctx.now() - Duration::days(OBSERVED_SPEND_WINDOW_DAYS);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let providers = batch_repo::list_providers(
            &mut conn,
            workspace,
            Some(PROVIDER_KIND),
            None,
            true,
            batch_repo::MAX_PAGE,
        )
        .await?;
        let spend =
            batch_repo::spend_by_provider(&mut conn, workspace, Some(CAPABILITY), since).await?;
        drop(conn);

        Ok(providers
            .into_iter()
            .map(|row| {
                let (unit_price, currency, price_source) =
                    match rate_card_price(&row.rate_card, row.rate_card_currency.as_deref()) {
                        Some((amount, currency)) => {
                            (Some(amount), Some(currency), "operator_rate_card")
                        }
                        None => (None, None, "none"),
                    };
                let observed = spend
                    .iter()
                    .filter(|entry| entry.provider_id == Some(row.id))
                    .map(|entry| ObservedSpend {
                        currency: entry.cost_currency.clone(),
                        amount: entry.amount,
                        calls: entry.calls,
                        cached_calls: entry.cached_calls,
                    })
                    .collect();
                ProviderPrice {
                    provider_id: row.id,
                    adapter_available: self.adapters.get(&row.slug).is_some(),
                    slug: row.slug,
                    display_name: row.display_name,
                    enabled: row.enabled,
                    priority: row.priority,
                    has_secret: row.has_secret,
                    unit_price,
                    currency,
                    price_source,
                    rate_card_set_at: row.rate_card_set_at,
                    observed,
                }
            })
            .collect())
    }

    // ── Provider tenants ────────────────────────────────────────────────────

    /// A page of provider tenants.
    pub async fn list_tenants(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        connect_state: Option<&str>,
        after: Option<(DateTime<Utc>, ProviderTenantId)>,
        ascending: bool,
        limit: i64,
    ) -> Result<Vec<batch_repo::TenantPageRow>, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(batch_repo::list_tenants_page(
            &mut conn,
            workspace,
            connect_state,
            after,
            ascending,
            limit,
        )
        .await?)
    }

    /// Register a provider tenant.
    pub async fn create_tenant(
        &self,
        scope: &WorkspaceScope,
        new: &tenant_repo::NewProviderTenant,
    ) -> Result<tenant_repo::ProviderTenantRow, VerificationError> {
        let new = new.clone();
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let new = new.clone();
            Box::pin(async move { tenant_repo::insert(conn, &new).await })
        })
        .await?;
        Ok(row)
    }

    /// One provider tenant.
    pub async fn find_tenant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ProviderTenantId,
    ) -> Result<tenant_repo::ProviderTenantRow, VerificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        tenant_repo::find(&mut conn, workspace, id)
            .await?
            .ok_or(VerificationError::NotFound)
    }

    /// Record that a human acknowledged what a tenant credential can reach.
    ///
    /// Without this the database refuses to let a privileged mechanism reach
    /// `connected` — domain-wide delegation and application permissions can read
    /// every mailbox in the tenant, and "the operator was shown what this can do
    /// and said yes" is a column rather than a screen somebody may have skipped.
    pub async fn acknowledge_blast_radius(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ProviderTenantId,
        by: UserId,
    ) -> Result<tenant_repo::ProviderTenantRow, VerificationError> {
        let now = self.ctx.now();
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                tenant_repo::acknowledge_blast_radius(conn, workspace, id, by, now).await?;
                tenant_repo::find(conn, workspace, id)
                    .await?
                    .ok_or(DbError::NotFound {
                        entity: "provider_tenant",
                    })
            })
        })
        .await?;
        Ok(row)
    }

    /// Seal a tenant-level secret.
    ///
    /// Returns the fingerprint — the SHA-256 of the plaintext, hex — and nothing
    /// else. An operator can compare it against the value they hold to confirm
    /// which key is installed, and it reveals nothing about the key itself.
    /// **The secret is never returned by any endpoint.**
    pub async fn store_tenant_credential(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        tenant: ProviderTenantId,
        purpose: &str,
        secret: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, VerificationError> {
        let keyring = self.keyring()?;
        let credential_id = tenant_repo::ProviderTenantCredentialId::new();
        let aad = Aad::for_row(
            workspace.as_uuid(),
            "provider_tenant_credential",
            "secret",
            credential_id.as_uuid(),
        );
        let envelope = Envelope::seal(
            &keyring,
            dek::PROVIDER_TENANT_CREDENTIAL,
            &aad,
            secret.as_bytes(),
        )
        .map_err(|_| VerificationError::Crypto)?;
        let fingerprint = hex::encode(Sha256::digest(secret.as_bytes()));

        let sealed = SealedSecret {
            ciphertext: envelope.ciphertext,
            nonce: envelope.nonce.to_vec(),
            key_id: envelope.key_id,
            alg: envelope.alg.to_owned(),
        };
        let purpose = purpose.to_owned();
        let stored = fingerprint.clone();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let sealed = sealed.clone();
            let purpose = purpose.clone();
            let stored = stored.clone();
            Box::pin(async move {
                tenant_repo::find(conn, workspace, tenant)
                    .await?
                    .ok_or(DbError::NotFound {
                        entity: "provider_tenant",
                    })?;
                tenant_repo::store_credential(
                    conn,
                    credential_id,
                    workspace,
                    tenant,
                    &purpose,
                    &sealed,
                    Some(&stored),
                    expires_at,
                )
                .await
            })
        })
        .await?;
        Ok(fingerprint)
    }

    /// Retire a provider tenant.
    ///
    /// Refused while mailboxes still authenticate through it: retiring one would
    /// leave them pointing at a credential nobody can see any more, and a
    /// mailbox that stops sending for an invisible reason is the failure this
    /// whole slice exists to prevent.
    pub async fn delete_tenant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ProviderTenantId,
    ) -> Result<(), VerificationError> {
        let now = self.ctx.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let mailboxes = batch_repo::mailboxes_on_tenant(&mut conn, workspace, id).await?;
        if mailboxes > 0 {
            return Err(VerificationError::TenantInUse { mailboxes });
        }
        if batch_repo::soft_delete_tenant(&mut conn, workspace, id, now).await? {
            Ok(())
        } else {
            Err(VerificationError::NotFound)
        }
    }

    /// Whether this workspace has a provider this build could actually call.
    ///
    /// Both halves matter: a configured provider with no adapter compiled in
    /// cannot answer, and an adapter with no configured provider has no key.
    pub async fn has_usable_provider(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
    ) -> Result<bool, VerificationError> {
        let now = self.ctx.now();
        let providers = lead_verify::waterfall(conn, workspace, PROVIDER_KIND, now).await?;
        Ok(providers
            .iter()
            .any(|provider| self.adapters.get(&provider.slug).is_some()))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The SHA-256 of an address as the verification path normalises it.
///
/// Mirrors `verify_address`: a parseable address hashes its normalised form, and
/// one that will not parse hashes its trimmed lowercase text, because that is
/// what the placeholder row stored.
fn normalized_hash(address: &str) -> Vec<u8> {
    tp_db::repo::lead::normalize_email(address).map_or_else(
        |_| tp_db::repo::lead::sha256_of(&address.trim().to_lowercase()),
        |email| email.sha256,
    )
}

/// The send-time default for a stored result.
fn policy_for(
    row: &result_repo::VerificationResultRow,
    verification_configured: bool,
) -> StatusPolicy {
    let status = EmailStatus::parse(&row.status).unwrap_or(EmailStatus::Unknown);
    let sub = row.sub_status.as_deref().and_then(parse_sub_status);
    let (policy, reason) = lead_verify::send_policy(status, sub, verification_configured);
    StatusPolicy {
        status: status.as_str(),
        sub_status: sub.map(SubStatus::as_str),
        policy: policy_name(policy),
        sends: policy.allows_send(),
        drop_reason_code: policy.drop_reason_code(status),
        reason: if reason.is_empty() {
            "The mailbox exists. Nothing about this address holds the send back.".to_owned()
        } else {
            reason.to_owned()
        },
    }
}

/// Parse the stored `sub_status` back into its type.
fn parse_sub_status(value: &str) -> Option<SubStatus> {
    Some(match value {
        "role" => SubStatus::Role,
        "disposable" => SubStatus::Disposable,
        "full_mailbox" => SubStatus::FullMailbox,
        "low_confidence" => SubStatus::LowConfidence,
        "greylisted" => SubStatus::Greylisted,
        "accepts_all_recipients" => SubStatus::AcceptsAllRecipients,
        "no_mx" => SubStatus::NoMx,
        "syntax" => SubStatus::Syntax,
        "seg_detected" => SubStatus::SegDetected,
        _ => return None,
    })
}

/// The operator's own price for one call, when they set one.
fn rate_card_price(
    rate_card: &serde_json::Value,
    currency: Option<&str>,
) -> Option<(Decimal, String)> {
    let amount = rate_card
        .get(CAPABILITY)
        .and_then(serde_json::Value::as_str)
        .and_then(|text| text.parse::<Decimal>().ok())?;
    Some((amount, currency?.to_owned()))
}

/// The preflight document stored on the batch.
///
/// Every number in it is a count of something real: how many leads were pinned,
/// which providers were in the waterfall at the moment of approval, and which
/// addresses matched nothing. No estimate goes in here without its source.
fn plan_document(
    providers: &[ProviderConfig],
    lead_count: usize,
    unmatched: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "capability": CAPABILITY,
        "leads_pinned": lead_count,
        "unmatched_addresses": unmatched.len(),
        "waterfall": providers
            .iter()
            .map(|provider| serde_json::json!({
                "provider_id": provider.id,
                "slug": provider.slug,
                "priority": provider.priority,
                "config_version": provider.config_version,
            }))
            .collect::<Vec<_>>(),
    })
}

/// The projected spend for a run, from the operator's rate card alone.
///
/// The minimum is zero on purpose: the local tier decides a real share of any
/// list for free, and cached answers are free too, so a floor above zero would
/// overstate what the run costs. The maximum assumes every lead reaches a paid
/// provider call, which is the honest ceiling. With no rate card the source is
/// `none` and there are no numbers — this product does not know what somebody
/// else's vendor charges.
fn project_cost(
    providers: &[ProviderConfig],
    lead_ids: &[LeadId],
) -> (Option<Decimal>, Option<Decimal>, &'static str) {
    let Some(price) = providers
        .iter()
        .find_map(|provider| provider.unit_price(CAPABILITY))
    else {
        return (None, None, "none");
    };
    let Ok(count) = i64::try_from(lead_ids.len()) else {
        return (None, None, "none");
    };
    let ceiling = price.0.saturating_mul(Decimal::from(count));
    (Some(Decimal::ZERO), Some(ceiling), "operator_rate_card")
}

/// Which leads a scope resolves to, and which addresses matched nothing.
async fn resolve_scope(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    scope: &BatchScope,
) -> Result<(Vec<LeadId>, Vec<String>), DbError> {
    match scope {
        BatchScope::Leads(ids) => {
            // Re-read through the lead table so an id from another workspace,
            // or a deleted lead, is silently absent rather than a unit that can
            // never answer.
            let present = batch_repo::lead_emails_for_ids(conn, workspace, ids).await?;
            Ok((present.into_iter().map(|(id, _)| id).collect(), Vec::new()))
        }
        BatchScope::List(list_id) => {
            let ids = batch_repo::lead_ids_on_list(
                conn,
                workspace,
                *list_id,
                i64::try_from(batch_repo::MAX_UNITS_PER_REQUEST).unwrap_or(i64::MAX),
            )
            .await?;
            Ok((ids, Vec::new()))
        }
        BatchScope::Emails(addresses) => {
            let normalized: Vec<String> = addresses
                .iter()
                .filter_map(|address| {
                    tp_db::repo::lead::normalize_email(address)
                        .ok()
                        .map(|email| email.normalized)
                })
                .collect();
            let matched = batch_repo::lead_ids_for_emails(conn, workspace, &normalized).await?;
            let found: std::collections::BTreeSet<&str> =
                matched.iter().map(|(email, _)| email.as_str()).collect();
            let unmatched = normalized
                .iter()
                .filter(|email| !found.contains(email.as_str()))
                .cloned()
                .collect();
            Ok((matched.into_iter().map(|(_, id)| id).collect(), unmatched))
        }
    }
}

/// Enqueue one verification job per lead, in chunks.
///
/// `dedupe_key` is `(kind, lead)` so a resubmitted batch collapses onto the job
/// that is already queued instead of paying for the same address twice. That is
/// the API-surface half of the double-charge control; the structural half is the
/// `provider_cache` lease the waterfall takes before it dials anybody.
async fn enqueue_verifications(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    addresses: &[(LeadId, String)],
    now: DateTime<Utc>,
) -> Result<usize, DbError> {
    let mut enqueued = 0_usize;
    for chunk in addresses.chunks(ENQUEUE_CHUNK) {
        let jobs: Vec<tp_db::queue::enqueue::Enqueue> = chunk
            .iter()
            .map(|(lead_id, email)| {
                tp_db::queue::enqueue::Enqueue::new(JOB_KIND, now)
                    .for_workspace(workspace)
                    .deduped_on(format!("{JOB_KIND}:{lead_id}"))
                    .with_payload(serde_json::json!({
                        "lead_id": lead_id,
                        "email": email,
                    }))
            })
            .collect();
        let results = tp_db::queue::enqueue::enqueue_many(&mut *conn, &jobs).await?;
        enqueued = enqueued.saturating_add(results.iter().filter(|row| row.inserted).count());
    }
    Ok(enqueued)
}

/// Read a provider id out of a detail document, if it carries one.
///
/// Present so the health write below has a total function to call; the detail
/// documents this module builds never carry one, so it always falls through to
/// the row's own id.
fn config_id_of(detail: &serde_json::Value) -> Option<Uuid> {
    detail
        .get("provider_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|text| Uuid::parse_str(text).ok())
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn every_status_publishes_a_send_time_default_that_says_why() {
        let policies = status_policies(true);
        for status in ["valid", "invalid", "catch_all", "risky", "unknown"] {
            let found = policies
                .iter()
                .find(|policy| policy.status == status && policy.sub_status.is_none())
                .unwrap_or_else(|| panic!("{status} has no published default"));
            assert!(
                !found.reason.is_empty(),
                "{status} must explain its default in words"
            );
        }
    }

    #[test]
    fn the_shipped_defaults_are_the_ones_the_documentation_promises() {
        let by = |status: &str, sub: Option<&str>| {
            status_policies(true)
                .into_iter()
                .find(|policy| policy.status == status && policy.sub_status == sub)
                .unwrap_or_else(|| panic!("{status}/{sub:?}"))
        };
        assert_eq!(by("valid", None).policy, "sendable");
        assert_eq!(by("invalid", None).policy, "excluded");
        assert_eq!(by("catch_all", None).policy, "catch_all_contract");
        assert_eq!(by("risky", None).policy, "excluded");
        assert_eq!(by("risky", Some("role")).policy, "excluded");
        assert_eq!(by("unknown", None).policy, "excluded");
        assert_eq!(
            by("unverified", None).policy,
            "held_pending_verification",
            "an unverified lead is held until it is checked, never sent on a guess"
        );
    }

    #[test]
    fn risky_never_silently_means_send_anyway() {
        // The failure this default exists to prevent: a `risky` verdict that
        // quietly sends is how a sending domain gets burned.
        for sub in [
            None,
            Some("role"),
            Some("disposable"),
            Some("low_confidence"),
        ] {
            let policy = status_policies(true)
                .into_iter()
                .find(|policy| policy.status == "risky" && policy.sub_status == sub)
                .or_else(|| {
                    status_policies(true)
                        .into_iter()
                        .find(|policy| policy.status == "risky" && policy.sub_status.is_none())
                })
                .expect("risky is published");
            assert!(!policy.sends, "risky/{sub:?} must not send by default");
            assert!(policy.drop_reason_code.is_some());
        }
    }

    #[test]
    fn an_instance_with_no_provider_sends_with_a_warning_rather_than_holding_forever() {
        let unconfigured = status_policies(false);
        let unverified = unconfigured
            .iter()
            .find(|policy| policy.status == "unverified")
            .expect("published");
        assert_eq!(unverified.policy, "sendable_with_warning");
        assert!(
            unverified
                .reason
                .contains("No verification provider is configured"),
            "the reason must name why the behaviour differs on this instance"
        );
        assert!(unverified.sends);
    }

    #[test]
    fn a_price_is_only_reported_when_the_operator_typed_one() {
        let card = serde_json::json!({ "verify.email": "0.004" });
        let (amount, currency) =
            rate_card_price(&card, Some("usd")).expect("a set rate card has a price");
        assert_eq!(amount.to_string(), "0.004");
        assert_eq!(currency, "usd");

        // A price with no currency is not a price.
        assert!(rate_card_price(&card, None).is_none());
        // An empty card yields nothing rather than zero: "free" and "unknown"
        // are different claims.
        assert!(rate_card_price(&serde_json::json!({}), Some("usd")).is_none());
        assert!(
            rate_card_price(&serde_json::json!({ "enrich.person": "1" }), Some("usd")).is_none(),
            "another capability's price is not this one's"
        );
    }

    #[test]
    fn a_projection_with_no_rate_card_reports_no_numbers_at_all() {
        let (min, max, source) = project_cost(&[], &[LeadId::new()]);
        assert!(min.is_none());
        assert!(max.is_none());
        assert_eq!(
            source, "none",
            "we never guess what somebody else's vendor charges"
        );
    }

    #[test]
    fn a_projection_floors_at_zero_because_the_local_tier_is_free() {
        let provider = ProviderConfig {
            id: Uuid::now_v7(),
            slug: "example".to_owned(),
            display_name: "Example".to_owned(),
            priority: 100,
            base_url: None,
            options: serde_json::json!({}),
            config_version: 1,
            rate_card: serde_json::json!({ "verify.email": "0.01" }),
            rate_card_currency: Some("usd".to_owned()),
            rate_card_set_at: None,
            secret_ciphertext: None,
            secret_nonce: None,
            secret_key_id: None,
        };
        let leads = vec![LeadId::new(), LeadId::new(), LeadId::new()];
        let (min, max, source) = project_cost(std::slice::from_ref(&provider), &leads);
        assert_eq!(min, Some(Decimal::ZERO));
        assert_eq!(max.map(|value| value.to_string()), Some("0.03".to_owned()));
        assert_eq!(source, "operator_rate_card");
    }

    #[test]
    fn the_unconfigured_error_names_the_setting_and_promises_no_billing() {
        let text = VerificationError::Unconfigured.to_string();
        assert!(text.contains("Settings"), "it must name where to go");
        assert!(
            text.contains("ships none"),
            "it must say this product sells no verification"
        );
    }

    #[test]
    fn a_missing_adapter_says_nothing_was_charged() {
        let error = VerificationError::NoAdapter {
            slug: "zerobounce".to_owned(),
        };
        assert!(error.is_unconfigured());
        assert!(error.to_string().contains("nothing was charged"));
    }

    #[test]
    fn a_list_scope_defaults_to_what_is_missing_or_stale_and_never_to_all() {
        assert_eq!(
            BatchScope::List(LeadListId::new()).scope_mode(),
            "stale_or_missing"
        );
        assert_eq!(BatchScope::Leads(Vec::new()).scope_mode(), "selected_rows");
    }

    #[test]
    fn every_stored_sub_status_parses_back() {
        for sub in [
            "role",
            "disposable",
            "full_mailbox",
            "low_confidence",
            "greylisted",
            "accepts_all_recipients",
            "no_mx",
            "syntax",
            "seg_detected",
        ] {
            assert_eq!(
                parse_sub_status(sub).map(SubStatus::as_str),
                Some(sub),
                "{sub} must round-trip through its stored spelling"
            );
        }
        assert!(parse_sub_status("greylisted_maybe").is_none());
    }

    #[test]
    fn the_plan_records_the_waterfall_that_was_approved() {
        let plan = plan_document(&[], 42, &["nobody@example.test".to_owned()]);
        assert_eq!(plan["leads_pinned"], 42);
        assert_eq!(plan["unmatched_addresses"], 1);
        assert_eq!(plan["capability"], CAPABILITY);
        assert!(plan["waterfall"].as_array().is_some_and(Vec::is_empty));
    }

    #[test]
    fn the_accuracy_sample_floor_is_high_enough_to_mean_something() {
        // A rate computed from a handful of checks is not a measurement, and a
        // screen that renders one is inventing a number about somebody's vendor.
        assert_eq!(ACCURACY_SAMPLE_FLOOR, 100);
    }
}
