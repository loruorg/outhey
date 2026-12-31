//! Suppression and do-not-contact — **enforced at enqueue, and again at send.**
//!
//! # The three levels
//!
//! Address, mail domain, and company domain. The last is not a duplicate of the
//! second: a lead whose personal address is at a free provider is still covered
//! by their employer's do-not-contact, and that is exactly the case an
//! address-only list misses.
//!
//! Above all three is `instance_suppression_entry`, which no workspace can
//! override. An instance-level do-not-contact is the operator's own promise.
//!
//! # Why enqueue *and* send
//!
//! F-238. A lead can be suppressed in the minutes between a campaign filling
//! its queue and the message leaving. Checking once, at enqueue, means the
//! unsubscribe that arrived thirty seconds later is ignored — and the whole
//! point of a suppression list is that the last word wins. [`guard`] is the
//! single function both call sites use, so the two checks cannot drift.
//!
//! # Removal is the recipient's, not the operator's
//!
//! A `complaint` or `unsubscribe` entry cannot be removed at all: the database
//! refuses it, this service refuses it, and the API answers `403
//! unsuppression_forbidden`. Everything else is a soft delete with a mandatory
//! reason, so an unsuppression is auditable and reversible.
//!
//! # Survives erasure
//!
//! An erased lead leaves a `lead_tombstone` carrying only `sha256` of the
//! address. Because every check here is against that same hash, the address
//! stays suppressed without the person being retained.

use chrono::{DateTime, Utc};
use tp_db::repo::lead::{self, NormalizedEmail, normalize_email, registrable_domain};
use tp_db::repo::suppression::{self, Candidate, Hit, RemovalOutcome, SuppressionRow};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{CampaignId, ImportBatchId, LeadId, SuppressionEntryId, UserId, WorkspaceId};

use crate::AppCtx;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum SuppressionError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The address is not an address.
    #[error("`{value}` is not a valid address: {detail}")]
    InvalidAddress {
        /// What was supplied.
        value: String,
        /// Why it was refused.
        detail: String,
    },
    /// The domain is not a domain.
    #[error("`{0}` is not a valid domain")]
    InvalidDomain(String),
    /// An entry type this product does not have.
    #[error("`{0}` is not a suppression entry type")]
    UnknownEntryType(String),
    /// A reason outside `suppression_entry_reason_chk`.
    #[error("`{0}` is not a suppression reason")]
    UnknownReason(String),
    /// The recipient's decision is not the operator's to reverse.
    #[error("a {0} suppression cannot be removed; the decision is the recipient's")]
    UnsuppressionForbidden(String),
    /// No such entry.
    #[error("no such suppression entry")]
    NotFound,
}

/// The reasons `suppression_entry_reason_chk` allows.
pub const REASONS: &[&str] = &[
    "hard_bounce",
    "complaint",
    "unsubscribe",
    "manual",
    "role_address",
    "invalid_syntax",
    "domain_suppressed",
    "global_do_not_contact",
    "hostile_reply",
];

/// The entry types `suppression_entry_type_chk` allows.
pub const ENTRY_TYPES: &[&str] = &["email", "domain", "company", "hash"];

/// One thing to suppress.
#[derive(Debug, Clone)]
pub struct NewEntry {
    /// `email`, `domain`, `company` or `hash`.
    pub entry_type: String,
    /// The address or domain. Absent only for a hash-only entry.
    pub value: Option<String>,
    /// The digest, for a hash-only entry — how an agency carries a client's
    /// do-not-contact list without ever receiving the addresses.
    pub value_sha256: Option<Vec<u8>>,
    /// Whether a domain entry covers subdomains.
    pub include_subdomains: bool,
    /// Why.
    pub reason: String,
    /// Free-form provenance.
    pub source: Option<String>,
    /// `workspace` or `campaign`.
    pub scope: String,
    /// The campaign, for a campaign-scoped entry.
    pub campaign_id: Option<CampaignId>,
    /// The bounce, message or thread that caused it.
    pub evidence_ref: Option<String>,
    /// The import that added it.
    pub import_batch_id: Option<ImportBatchId>,
}

impl NewEntry {
    /// An address suppression.
    #[must_use]
    pub fn address(value: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            entry_type: "email".to_owned(),
            value: Some(value.into()),
            value_sha256: None,
            include_subdomains: false,
            reason: reason.into(),
            source: None,
            scope: "workspace".to_owned(),
            campaign_id: None,
            evidence_ref: None,
            import_batch_id: None,
        }
    }

    /// A domain suppression.
    #[must_use]
    pub fn domain(value: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            entry_type: "domain".to_owned(),
            include_subdomains: true,
            ..Self::address(value, reason)
        }
    }

    /// A company-level suppression, matched against `lead.company_domain`.
    #[must_use]
    pub fn company(value: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            entry_type: "company".to_owned(),
            include_subdomains: true,
            ..Self::address(value, reason)
        }
    }
}

/// One address being checked.
#[derive(Debug, Clone)]
pub struct Subject {
    /// The caller's key — a lead id, a row number, anything. Echoed back.
    pub key: String,
    /// The address.
    pub email: Option<String>,
    /// The lead's company domain, when the caller knows it.
    pub company_domain: Option<String>,
}

impl Subject {
    /// A subject built from a lead id and its address.
    #[must_use]
    pub fn lead(id: LeadId, email: impl Into<String>, company_domain: Option<String>) -> Self {
        Self {
            key: id.as_uuid().to_string(),
            email: Some(email.into()),
            company_domain,
        }
    }
}

/// Suppression, as the rest of the product uses it.
#[derive(Debug, Clone)]
pub struct SuppressionService {
    ctx: AppCtx,
}

impl SuppressionService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// **The gate.** Which of these subjects must not be contacted.
    ///
    /// Called at enqueue and again at send. Two round trips regardless of how
    /// many subjects, because a per-lead query on the send path is how a
    /// mailbox fleet ends up rate-limited by its own database.
    pub async fn guard(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        subjects: &[Subject],
        campaign: Option<CampaignId>,
    ) -> Result<Vec<Hit>, SuppressionError> {
        if subjects.is_empty() {
            return Ok(Vec::new());
        }
        let candidates: Vec<Candidate> = subjects
            .iter()
            .map(|subject| {
                let email = subject
                    .email
                    .as_deref()
                    .and_then(|value| normalize_email(value).ok());
                Candidate {
                    key: subject.key.clone(),
                    email_sha256: email.as_ref().map(|email| email.sha256.clone()),
                    email_domain: email.as_ref().map(|email| email.domain.clone()),
                    company_domain: subject
                        .company_domain
                        .as_deref()
                        .and_then(registrable_domain),
                }
            })
            .collect();

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let hits = suppression::check(&mut conn, workspace, &candidates, campaign).await?;
        Ok(hits)
    }

    // There is deliberately no single-address convenience over [`guard`].
    //
    // There was one, and nothing called it in two years. Every real
    // single-address check needs to run inside a transaction the caller
    // already holds — `LeadService::create` refuses a suppressed address in
    // the same transaction that would insert the lead (services/lead.rs:304),
    // and the import's per-row check runs inside the batch's
    // (jobs/lead_import.rs:1723) — and a wrapper over [`guard`] cannot do
    // that, because [`guard`] takes a second connection out of the pool.
    // Those callers use [`suppression::check`] directly with a one-element
    // `Candidate` slice, which is the same query this would have run.
    //
    // A convenience that no correct caller can use is not a convenience; it
    // is a second road to the same gate, free to disagree with the first.

    /// Add an entry, and mirror it onto the leads it covers.
    ///
    /// The mirror is written in the same transaction, so the grid's
    /// `suppressed` filter can never disagree with the authoritative check.
    pub async fn add(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        entry: &NewEntry,
        actor: Option<UserId>,
    ) -> Result<SuppressionRow, SuppressionError> {
        if !ENTRY_TYPES.contains(&entry.entry_type.as_str()) {
            return Err(SuppressionError::UnknownEntryType(entry.entry_type.clone()));
        }
        if !REASONS.contains(&entry.reason.as_str()) {
            return Err(SuppressionError::UnknownReason(entry.reason.clone()));
        }

        let normalized = self.normalize(entry)?;
        let now = self.now();
        let id = SuppressionEntryId::new();
        let entry = entry.clone();

        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let entry = entry.clone();
            let normalized = normalized.clone();
            Box::pin(async move {
                let row = suppression::add(
                    conn,
                    workspace,
                    id,
                    &entry.entry_type,
                    normalized.value.as_deref(),
                    normalized.hash.as_deref(),
                    entry.include_subdomains,
                    &entry.reason,
                    entry.source.as_deref(),
                    &entry.scope,
                    entry.campaign_id,
                    actor,
                    entry.import_batch_id,
                    entry.evidence_ref.as_deref(),
                    now,
                )
                .await?;

                match entry.entry_type.as_str() {
                    "email" | "hash" => {
                        if let Some(hash) = &normalized.hash {
                            lead::mark_suppressed(
                                conn,
                                workspace,
                                std::slice::from_ref(hash),
                                row.id,
                                now,
                            )
                            .await?;
                        }
                    }
                    _ => {
                        if let Some(value) = &normalized.value {
                            lead::mark_suppressed_by_domain(
                                conn,
                                workspace,
                                value,
                                entry.include_subdomains,
                                row.id,
                                now,
                            )
                            .await?;
                        }
                    }
                }
                Ok(row)
            })
        })
        .await?;
        Ok(row)
    }

    /// Add many entries — the suppression-list import.
    ///
    /// Returns one result per input, so a partly-valid file reports which lines
    /// were refused and why instead of failing wholesale.
    pub async fn add_many(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        entries: &[NewEntry],
        actor: Option<UserId>,
    ) -> Vec<Result<SuppressionRow, SuppressionError>> {
        let mut results = Vec::with_capacity(entries.len());
        for entry in entries {
            results.push(self.add(scope, workspace, entry, actor).await);
        }
        results
    }

    /// Remove an entry, with a mandatory reason.
    pub async fn remove(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SuppressionEntryId,
        removal_reason: &str,
        actor: Option<UserId>,
    ) -> Result<(), SuppressionError> {
        let now = self.now();
        let removal_reason = removal_reason.to_owned();
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let removal_reason = removal_reason.clone();
            Box::pin(async move {
                let existing = suppression::find(conn, workspace, id).await?;
                let outcome =
                    suppression::remove(conn, workspace, id, &removal_reason, actor, now).await?;
                if outcome == RemovalOutcome::Removed {
                    lead::clear_suppression_mirror(conn, workspace, id, now).await?;
                }
                Ok((outcome, existing))
            })
        })
        .await?;

        match outcome {
            (RemovalOutcome::Removed, _) => Ok(()),
            (RemovalOutcome::Refused, existing) => Err(SuppressionError::UnsuppressionForbidden(
                existing.map_or_else(|| "complaint".to_owned(), |row| row.reason),
            )),
            (RemovalOutcome::NotFound, _) => Err(SuppressionError::NotFound),
        }
    }

    /// The workspace's list.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        entry_type: Option<&str>,
        reason: Option<&str>,
        q: Option<&str>,
        after: Option<(DateTime<Utc>, SuppressionEntryId)>,
        limit: i64,
    ) -> Result<Vec<SuppressionRow>, SuppressionError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(suppression::list(&mut conn, workspace, entry_type, reason, q, after, limit).await?)
    }

    /// How many entries, by reason.
    pub async fn counts_by_reason(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Vec<(String, i64)>, SuppressionError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(suppression::counts_by_reason(&mut conn, workspace).await?)
    }

    /// One entry.
    pub async fn find(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SuppressionEntryId,
    ) -> Result<SuppressionRow, SuppressionError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        suppression::find(&mut conn, workspace, id)
            .await?
            .ok_or(SuppressionError::NotFound)
    }

    /// Normalise an entry's value into the columns the schema stores.
    #[allow(
        clippy::unused_self,
        reason = "kept a method so instance-level and workspace-level normalisation stay one call site when the instance policy starts varying"
    )]
    fn normalize(&self, entry: &NewEntry) -> Result<Normalized, SuppressionError> {
        match entry.entry_type.as_str() {
            "email" => {
                let raw = entry.value.clone().unwrap_or_default();
                let email: NormalizedEmail =
                    normalize_email(&raw).map_err(|error| SuppressionError::InvalidAddress {
                        value: raw.clone(),
                        detail: error.to_string(),
                    })?;
                Ok(Normalized {
                    value: Some(email.normalized),
                    hash: Some(email.sha256),
                })
            }
            "hash" => Ok(Normalized {
                value: None,
                hash: entry.value_sha256.clone(),
            }),
            _ => {
                let raw = entry.value.clone().unwrap_or_default();
                let domain = registrable_domain(host_of(&raw))
                    .ok_or_else(|| SuppressionError::InvalidDomain(raw.clone()))?;
                Ok(Normalized {
                    value: Some(domain),
                    hash: None,
                })
            }
        }
    }
}

/// Reduce an operator-supplied string to a bare hostname.
///
/// Operators paste what they have in front of them: `https://mail.Target.co.uk`,
/// sometimes with a path or a port, sometimes just the host. Refusing a paste
/// that plainly names a domain teaches people the list is fussy and pushes them
/// to hand-edit entries, which is how the wrong domain ends up suppressed. This
/// only widens what is *accepted* — the result still goes through
/// [`registrable_domain`], so what is stored is the reduced form either way.
fn host_of(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let without_userinfo = without_scheme
        .rsplit_once('@')
        .map_or(without_scheme, |(_, rest)| rest);
    let host = without_userinfo
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_userinfo);
    host.split_once(':').map_or(host, |(name, _)| name)
}

#[derive(Debug, Clone)]
struct Normalized {
    value: Option<String>,
    hash: Option<Vec<u8>>,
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

    fn service() -> SuppressionService {
        // `connect_lazy` gives a real pool that has never connected, which is
        // all the normalisation tests below need — and a test that
        // accidentally touched the database would fail loudly rather than pass
        // against nothing.
        let config = crate::config::AppConfig::for_tests();
        let pool = tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).expect("lazy pool");
        let ctx = crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            pool,
            config,
            tokio_util::sync::CancellationToken::new(),
        ));
        SuppressionService::new(ctx)
    }

    #[tokio::test]
    async fn an_address_is_normalised_and_hashed_so_case_cannot_evade_the_list() {
        let service = service();
        let upper = service
            .normalize(&NewEntry::address("JO@Target.com", "unsubscribe"))
            .expect("valid");
        let lower = service
            .normalize(&NewEntry::address("jo@target.com", "unsubscribe"))
            .expect("valid");
        assert_eq!(upper.value.as_deref(), Some("jo@target.com"));
        assert_eq!(upper.hash, lower.hash);
        assert_eq!(upper.hash.map(|hash| hash.len()), Some(32));
    }

    #[tokio::test]
    async fn a_domain_entry_is_reduced_to_its_registrable_form() {
        let service = service();
        let entry = service
            .normalize(&NewEntry::domain("https://mail.Target.co.uk", "manual"))
            .expect("valid");
        assert_eq!(entry.value.as_deref(), Some("target.co.uk"));
        assert_eq!(entry.hash, None);
    }

    #[tokio::test]
    async fn a_hash_only_entry_keeps_no_plaintext() {
        let service = service();
        let mut entry = NewEntry::address("ignored@example.com", "global_do_not_contact");
        entry.entry_type = "hash".to_owned();
        entry.value_sha256 = Some(vec![7; 32]);
        let normalized = service.normalize(&entry).expect("valid");
        assert_eq!(normalized.value, None);
        assert_eq!(normalized.hash, Some(vec![7; 32]));
    }

    #[tokio::test]
    async fn a_broken_address_is_refused_with_the_value_named() {
        let service = service();
        let error = service
            .normalize(&NewEntry::address("not-an-address", "manual"))
            .expect_err("refused");
        match error {
            SuppressionError::InvalidAddress { value, .. } => assert_eq!(value, "not-an-address"),
            other => panic!("expected InvalidAddress, got {other:?}"),
        }
    }

    #[test]
    fn a_domain_entry_covers_subdomains_by_default_and_an_address_never_does() {
        assert!(NewEntry::domain("target.com", "manual").include_subdomains);
        assert!(NewEntry::company("target.com", "manual").include_subdomains);
        assert!(!NewEntry::address("jo@target.com", "manual").include_subdomains);
    }

    #[test]
    fn the_vocabularies_match_the_schemas_check_constraints() {
        // `suppression_entry_reason_chk` and `suppression_entry_type_chk`.
        assert_eq!(REASONS.len(), 9);
        assert!(REASONS.contains(&"hostile_reply"));
        assert_eq!(ENTRY_TYPES, &["email", "domain", "company", "hash"]);
    }
}
