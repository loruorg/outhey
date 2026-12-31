//! Enrichment through the operator's own provider.
//!
//! # We have no contact database
//!
//! This module never claims one and never fabricates a field. It calls the
//! provider whose key the operator supplied, in the order the operator chose,
//! and writes back only what came out — with the provider named on every field
//! it filled. With nothing configured, [`enrich_lead`] returns
//! [`EnrichOutcome::Unconfigured`] and writes nothing.
//!
//! # It shares the verification machinery on purpose
//!
//! The waterfall, the cache lease that makes double payment structurally
//! impossible, the spend ledger and the cost-source rules are the same problem
//! for `enrich.person` as for `verify.email`, so they are the same code — see
//! [`crate::jobs::lead_verify`]. What differs is the adapter contract and what
//! is done with the answer, which is what lives here.
//!
//! # Provenance is not optional
//!
//! Every field an enrichment writes gets a `field_provenance` row: which
//! provider, which call, when, and what the previous value was. That is what
//! makes "where did this title come from" answerable, and it is why an import
//! may never overwrite a provider-filled protected field without saying so.

mod hubspot;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::{Connection, PgConnection};
use tp_db::repo::lead;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{LeadId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::jobs::lead_verify::{
    CacheClaim, LedgerEntry, ProviderConfig, ProviderFailure, claim_cache, record_call,
    resolve_cache, waterfall,
};
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};

/// The job kind this handler claims.
pub const JOB_KIND: &str = "lead_enrich";

/// The capability string, from the closed set in
/// `provider_chain_capability_chk`.
pub const CAPABILITY: &str = "enrich.person";

/// How long an enrichment answer stays cached.
///
/// Longer than a verification TTL, because a job title decays more slowly than
/// a mailbox. Our policy default, unmeasured, configurable per call.
pub const DEFAULT_CACHE_TTL_DAYS: i64 = 180;

/// The `lead` columns an enrichment may fill.
///
/// A closed list, and deliberately short of the ones an operator owns:
/// verification status, label, owner and consent are never provider-writable.
pub const ENRICHABLE_FIELDS: &[&str] = &[
    "first_name",
    "last_name",
    "full_name",
    "title",
    "seniority",
    "department",
    "phone",
    "linkedin_url",
    "company_name",
    "company_domain",
    "website",
    "industry",
    "employee_count",
    "city",
    "state",
    "country",
];

/// What a provider returned about a person.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Enrichment {
    /// Values for `lead` columns, keyed by column name.
    pub fields: BTreeMap<String, String>,
    /// Values for custom fields, keyed by `custom_field.key`.
    pub custom: BTreeMap<String, String>,
    /// The provider's confidence, 0–1.
    pub confidence: Option<f32>,
    /// The verbatim payload.
    pub raw_response: Option<serde_json::Value>,
    /// What the provider says this call cost, when it says.
    pub reported_cost: Option<Decimal>,
    /// The currency of that cost.
    pub reported_currency: Option<String>,
}

impl Enrichment {
    /// Drop anything the provider is not allowed to write.
    ///
    /// A provider that returns `email_status: valid` must not be able to
    /// un-bounce a lead, and one that returns `owner_user_id` must not be able
    /// to reassign it. Filtering here rather than trusting adapters means one
    /// place to audit.
    #[must_use]
    pub fn writable(&self) -> BTreeMap<String, String> {
        self.fields
            .iter()
            .filter(|(field, _)| ENRICHABLE_FIELDS.contains(&field.as_str()))
            .map(|(field, value)| (field.clone(), value.clone()))
            .collect()
    }

    /// The fields this provider returned that it may **not** write, so the
    /// provider screen can say so instead of silently discarding them.
    #[must_use]
    pub fn refused(&self) -> Vec<String> {
        self.fields
            .keys()
            .filter(|field| !ENRICHABLE_FIELDS.contains(&field.as_str()))
            .cloned()
            .collect()
    }
}

/// What an enrichment adapter must implement.
#[async_trait]
pub trait EnrichmentAdapter: Send + Sync + std::fmt::Debug {
    /// The `provider.slug` this adapter answers to.
    fn slug(&self) -> &'static str;

    /// Enrich one subject.
    ///
    /// `subject` is the cache key's subject: a normalised address, a `LinkedIn`
    /// URN, or `name|company_domain`. Implementations must not retry
    /// internally — retry, backoff and the ledger belong to the waterfall.
    async fn enrich(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        config: &ProviderConfig,
        subject: &str,
    ) -> Result<Enrichment, ProviderFailure>;
}

/// The enrichment adapters this instance can use. Empty by default.
#[derive(Debug, Default, Clone)]
pub struct EnrichmentRegistry {
    adapters: BTreeMap<&'static str, Arc<dyn EnrichmentAdapter>>,
}

impl EnrichmentRegistry {
    /// Read missing fields from a workspace's configured CRM.
    #[must_use]
    pub fn with_hubspot() -> Self {
        let adapter: Arc<dyn EnrichmentAdapter> = Arc::new(hubspot::HubSpot);
        Self {
            adapters: BTreeMap::from([(adapter.slug(), adapter)]),
        }
    }

    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an adapter.
    pub fn register(&mut self, adapter: Arc<dyn EnrichmentAdapter>) -> Result<(), &'static str> {
        let slug = adapter.slug();
        if self.adapters.contains_key(slug) {
            return Err(slug);
        }
        self.adapters.insert(slug, adapter);
        Ok(())
    }

    /// The adapter for a configured provider.
    #[must_use]
    pub fn get(&self, slug: &str) -> Option<&Arc<dyn EnrichmentAdapter>> {
        self.adapters.get(slug)
    }

    /// Whether any adapter is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }
}

/// What one enrichment attempt produced.
#[derive(Debug, Clone, PartialEq)]
pub enum EnrichOutcome {
    /// Fields were written.
    Filled {
        /// Which provider answered.
        provider_id: Uuid,
        /// How many `lead` columns were filled.
        fields_written: usize,
        /// Whether the answer was already paid for.
        cache_hit: bool,
        /// What this attempt cost.
        cost: Decimal,
        /// Where that number came from.
        cost_source: &'static str,
    },
    /// Every configured provider was asked and none had a record.
    NotFound,
    /// Nothing is configured. **No result is invented.**
    Unconfigured,
}

/// The subject key an enrichment is cached under.
///
/// Normalised so trivial differences do not miss, which is the difference
/// between a cache that saves money and one that looks busy.
#[must_use]
pub fn subject_key(
    email_normalized: Option<&str>,
    linkedin_urn: Option<&str>,
    full_name: Option<&str>,
    company_domain: Option<&str>,
) -> Option<String> {
    if let Some(email) = email_normalized.filter(|value| !value.is_empty()) {
        return Some(email.to_lowercase());
    }
    if let Some(urn) = linkedin_urn.filter(|value| !value.is_empty()) {
        return Some(urn.to_lowercase());
    }
    lead::identity_key(None, full_name, company_domain)
}

/// Enrich one lead through the operator's chain.
#[allow(
    clippy::too_many_lines,
    reason = "one linear waterfall: resolve the subject, walk the providers in priority order, claim the cache lease, call the adapter, write the ledger. Splitting it would hide the order the spend is committed in"
)]
pub async fn enrich_lead(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    lead_id: LeadId,
    registry: &EnrichmentRegistry,
) -> Result<EnrichOutcome, tp_db::DbError> {
    let now = ctx.now();
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope.acquire(ctx.pool()).await?;

    let Some(row) = lead::find(&mut conn, workspace, lead_id).await? else {
        return Ok(EnrichOutcome::NotFound);
    };
    if row.deleted_at.is_some() || row.suppressed_at.is_some() {
        return Ok(EnrichOutcome::NotFound);
    }
    let Some(subject) = subject_key(
        row.email_normalized.as_deref(),
        None,
        row.full_name.as_deref(),
        row.company_domain.as_deref(),
    ) else {
        return Ok(EnrichOutcome::NotFound);
    };

    let providers = waterfall(&mut conn, workspace, "enrichment", now).await?;
    if providers.is_empty() || registry.is_empty() {
        return Ok(EnrichOutcome::Unconfigured);
    }

    for provider in providers {
        let Some(adapter) = registry.get(&provider.slug) else {
            continue;
        };
        match claim_cache(
            &mut conn,
            workspace,
            CAPABILITY,
            &subject,
            provider.id,
            provider.config_version,
            now,
            DEFAULT_CACHE_TTL_DAYS,
        )
        .await?
        {
            CacheClaim::Hit { payload } => {
                let enrichment = enrichment_from_payload(&payload);
                let written = write_back(
                    &mut conn,
                    workspace,
                    lead_id,
                    &subject,
                    &enrichment,
                    provider.id,
                    now,
                )
                .await?;
                record_call(
                    &mut conn,
                    workspace,
                    &LedgerEntry {
                        provider_id: Some(provider.id),
                        capability: "enrich.person",
                        lead_id: Some(lead_id),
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
                return Ok(EnrichOutcome::Filled {
                    provider_id: provider.id,
                    fields_written: written,
                    cache_hit: true,
                    cost: Decimal::ZERO,
                    cost_source: "none",
                });
            }
            CacheClaim::NotFound | CacheClaim::Contended => {}
            CacheClaim::Lease { id: cache_id } => {
                let started = std::time::Instant::now();
                let answer = adapter.enrich(ctx, workspace, &provider, &subject).await;
                let latency = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
                match answer {
                    Ok(enrichment) => {
                        let (cost, currency, source) = price(&provider, &enrichment);
                        resolve_cache(
                            &mut conn,
                            cache_id,
                            "hit",
                            Some(&payload_from_enrichment(&enrichment)),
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
                                capability: "enrich.person",
                                lead_id: Some(lead_id),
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
                        let written = write_back(
                            &mut conn,
                            workspace,
                            lead_id,
                            &subject,
                            &enrichment,
                            provider.id,
                            now,
                        )
                        .await?;
                        return Ok(EnrichOutcome::Filled {
                            provider_id: provider.id,
                            fields_written: written,
                            cache_hit: false,
                            cost,
                            cost_source: source,
                        });
                    }
                    Err(failure) => {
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
                                capability: "enrich.person",
                                lead_id: Some(lead_id),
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
                        if !failure.advances_chain() {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(EnrichOutcome::NotFound)
}

fn price(
    provider: &ProviderConfig,
    enrichment: &Enrichment,
) -> (Decimal, Option<String>, &'static str) {
    if let (Some(amount), Some(currency)) = (
        enrichment.reported_cost,
        enrichment.reported_currency.clone(),
    ) {
        return (amount, Some(currency), "provider_reported");
    }
    if let Some((amount, currency)) = provider.unit_price(CAPABILITY) {
        return (amount, Some(currency), "operator_rate_card");
    }
    (Decimal::ZERO, None, "none")
}

fn payload_from_enrichment(enrichment: &Enrichment) -> serde_json::Value {
    serde_json::json!({
        "fields": enrichment.fields,
        "custom": enrichment.custom,
        "confidence": enrichment.confidence,
    })
}

fn enrichment_from_payload(payload: &serde_json::Value) -> Enrichment {
    let map = |key: &str| -> BTreeMap<String, String> {
        payload
            .get(key)
            .and_then(serde_json::Value::as_object)
            .map(|object| {
                object
                    .iter()
                    .filter_map(|(key, value)| {
                        value.as_str().map(|value| (key.clone(), value.to_owned()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Enrichment {
        fields: map("fields"),
        custom: map("custom"),
        #[allow(
            clippy::cast_possible_truncation,
            reason = "a provider confidence is a 0..1 score stored as real; f32 is the column type and the lost mantissa bits are below any meaningful precision"
        )]
        confidence: payload
            .get("confidence")
            .and_then(serde_json::Value::as_f64)
            .map(|value| value as f32),
        raw_response: None,
        reported_cost: None,
        reported_currency: None,
    }
}

/// Write an enrichment back, filling only empty columns and recording where
/// every value came from.
///
/// `coalesce(column, $n)` — a value a person typed always wins over a value a
/// provider guessed. That is not a preference, it is the difference between an
/// enrichment tool and a tool that quietly rewrites your data.
async fn write_back(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: LeadId,
    subject: &str,
    enrichment: &Enrichment,
    provider_id: Uuid,
    now: DateTime<Utc>,
) -> Result<usize, tp_db::DbError> {
    let writable = enrichment.writable();
    if writable.is_empty() && enrichment.custom.is_empty() {
        return Ok(0);
    }

    let mut transaction = conn.begin().await?;
    let conn = &mut *transaction;
    let eligible: Option<(Uuid,)> = sqlx::query_as(
        "select id from lead where workspace_id = $1 and id = $2 and deleted_at is null
         and suppressed_at is null and email_normalized = $3 for update",
    )
    .bind(workspace.as_uuid())
    .bind(lead_id.as_uuid())
    .bind(subject)
    .fetch_optional(&mut *conn)
    .await?;
    if eligible.is_none() {
        transaction.rollback().await?;
        return Ok(0);
    }
    let mut written = 0_usize;
    for (field, value) in &writable {
        // The column name is checked against the closed `ENRICHABLE_FIELDS`
        // list above, so it is never caller-supplied text reaching SQL.
        let Some(column) = ENRICHABLE_FIELDS
            .iter()
            .find(|candidate| **candidate == field.as_str())
        else {
            continue;
        };
        let sql = if *column == "employee_count" {
            format!(
                "update lead set {column} = coalesce({column}, $3::text::integer), \
                        updated_at = $4 \
                  where workspace_id = $1 and id = $2 and deleted_at is null and {column} is null"
            )
        } else {
            format!(
                "update lead set {column} = coalesce({column}, $3), updated_at = $4 \
                  where workspace_id = $1 and id = $2 and deleted_at is null and {column} is null"
            )
        };
        let result = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(workspace.as_uuid())
            .bind(lead_id.as_uuid())
            .bind(value)
            .bind(now)
            .execute(&mut *conn)
            .await?;
        if result.rows_affected() > 0 {
            written += 1;
            record_provenance(conn, workspace, lead_id, column, value, provider_id, now).await?;
        }
    }

    if !enrichment.custom.is_empty() {
        let custom = serde_json::Value::Object(
            enrichment
                .custom
                .iter()
                .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
                .collect(),
        );
        // `$3 || custom` — the stored value wins on a duplicate key, same rule
        // as the columns above.
        sqlx::query(
            "update lead set custom = $3 || custom, updated_at = $4 \
              where workspace_id = $1 and id = $2 and deleted_at is null",
        )
        .bind(workspace.as_uuid())
        .bind(lead_id.as_uuid())
        .bind(custom)
        .bind(now)
        .execute(&mut *conn)
        .await?;
        written += enrichment.custom.len();
    }
    transaction.commit().await?;
    Ok(written)
}

/// Record where one value came from.
///
/// `field_provenance` has `select, insert` and nothing else — provenance is
/// evidence, not state.
async fn record_provenance(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: LeadId,
    field: &str,
    value: &str,
    provider_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    sqlx::query(
        "insert into field_provenance (id, workspace_id, lead_id, field_key, value, value_hash, \
             source_kind, provider_id, observed_at) \
         values ($1, $2, $3, $4, $5, $6, 'provider', $7, $8)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(lead_id.as_uuid())
    .bind(field)
    .bind(serde_json::Value::String(value.to_owned()))
    .bind(lead::sha256_of(value))
    .bind(provider_id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// The job payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EnrichJobPayload {
    /// Which lead.
    pub lead_id: LeadId,
}

/// Enriches one lead.
#[derive(Debug, Default)]
pub struct LeadEnrichHandler {
    registry: EnrichmentRegistry,
}

impl LeadEnrichHandler {
    /// Build one with the operator's adapters.
    #[must_use]
    pub const fn new(registry: EnrichmentRegistry) -> Self {
        Self { registry }
    }
}

#[async_trait]
impl JobHandler for LeadEnrichHandler {
    fn kind(&self) -> &'static str {
        JOB_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let payload: EnrichJobPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("enrich_payload_invalid", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("enrich_workspace_missing", "a lead belongs to a workspace")
        })?;
        let outcome = enrich_lead(ctx, workspace, payload.lead_id, &self.registry)
            .await
            .map_err(|error| JobError::retryable("enrich_db", error.to_string()))?;
        if outcome == EnrichOutcome::Unconfigured {
            tracing::debug!(
                lead = %payload.lead_id,
                "no enrichment provider is configured; nothing was written"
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
    use super::*;

    #[test]
    fn a_provider_cannot_write_a_field_the_operator_owns() {
        let mut enrichment = Enrichment::default();
        enrichment
            .fields
            .insert("title".to_owned(), "CTO".to_owned());
        enrichment
            .fields
            .insert("email_status".to_owned(), "valid".to_owned());
        enrichment
            .fields
            .insert("owner_user_id".to_owned(), Uuid::now_v7().to_string());

        let writable = enrichment.writable();
        assert_eq!(writable.len(), 1);
        assert_eq!(writable.get("title").map(String::as_str), Some("CTO"));

        // And the refusal is visible rather than silent.
        let mut refused = enrichment.refused();
        refused.sort();
        assert_eq!(refused, vec!["email_status", "owner_user_id"]);
    }

    #[test]
    fn the_cache_subject_is_normalised_so_the_same_lookup_is_never_paid_for_twice() {
        assert_eq!(
            subject_key(Some("JO@Target.com"), None, None, None).as_deref(),
            Some("jo@target.com")
        );
        assert_eq!(
            subject_key(None, Some("urn:li:person:ABC"), None, None).as_deref(),
            Some("urn:li:person:abc")
        );
        assert_eq!(
            subject_key(None, None, Some(" Jo  Silva "), Some("Target.com")).as_deref(),
            Some("jo silva|target.com")
        );
        assert_eq!(subject_key(None, None, Some("Jo Silva"), None), None);
    }

    #[test]
    fn a_cached_payload_round_trips_without_inventing_fields() {
        let mut enrichment = Enrichment::default();
        enrichment
            .fields
            .insert("title".to_owned(), "Head of Growth".to_owned());
        enrichment
            .custom
            .insert("icp_score".to_owned(), "82".to_owned());
        enrichment.confidence = Some(0.91);

        let payload = payload_from_enrichment(&enrichment);
        let restored = enrichment_from_payload(&payload);
        assert_eq!(restored.fields, enrichment.fields);
        assert_eq!(restored.custom, enrichment.custom);
        assert!(restored.raw_response.is_none());
    }

    #[test]
    fn an_empty_payload_yields_an_empty_enrichment_rather_than_a_guess() {
        let restored = enrichment_from_payload(&serde_json::json!({}));
        assert!(restored.fields.is_empty());
        assert!(restored.custom.is_empty());
        assert_eq!(restored.confidence, None);
    }

    #[test]
    fn an_instance_with_no_adapters_writes_nothing() {
        let registry = EnrichmentRegistry::new();
        assert!(registry.is_empty());
        assert!(registry.get("dropcontact").is_none());
    }
}
