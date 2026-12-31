//! Queries and row structs for the `suppression` aggregate.
//!
//! # The three levels, and why each exists
//!
//! - **address** (`entry_type = 'email'`, or `'hash'` when the operator holds
//!   only the digest) — one person said no.
//! - **domain** — every address at a mail domain, optionally including
//!   subdomains. This is how "stop mailing anyone @competitor.com" is one row
//!   rather than a list that goes stale.
//! - **company** — matched against `lead.company_domain` rather than the
//!   address domain, so a lead whose personal address is at a free provider is
//!   still covered by their employer's do-not-contact.
//!
//! Above all three sits `instance_suppression_entry`, which no workspace can
//! override. An instance-level do-not-contact is the operator's own promise and
//! it outranks every tenant.
//!
//! # Checked twice, on purpose
//!
//! [`check`] is called at **enqueue** and again at **send** (F-238). The second
//! call is not redundant: a lead can be suppressed in the minutes between a
//! campaign filling its queue and the message going out, and the whole point of
//! a suppression list is that the *last* word wins.
//!
//! # Removal is a soft delete with a mandatory reason
//!
//! `suppression_entry_removal_chk` refuses a removal with no reason and refuses
//! one at all for `complaint` and `unsubscribe`. That decision belongs to the
//! recipient, not to the operator, and the database says so rather than a
//! handler that a new endpoint could forget to call.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{CampaignId, ImportBatchId, SuppressionEntryId, UserId, WorkspaceId};

use crate::error::DbError;

/// One suppression entry.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SuppressionRow {
    /// Primary key.
    pub id: SuppressionEntryId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `email`, `domain`, `company` or `hash`.
    pub entry_type: String,
    /// The normalised value. Null for a hash-only entry.
    pub value: Option<String>,
    /// `sha256` of the normalised address, when there is one.
    pub value_sha256: Option<Vec<u8>>,
    /// Whether a domain entry covers its subdomains.
    pub include_subdomains: bool,
    /// Why.
    pub reason: String,
    /// Free-form provenance.
    pub source: Option<String>,
    /// `workspace` or `campaign`.
    pub scope: String,
    /// The campaign, for a campaign-scoped entry.
    pub campaign_id: Option<CampaignId>,
    /// Whether the operator may remove it. True for complaints and
    /// unsubscribes.
    pub unsuppressible: bool,
    /// Who added it.
    pub created_by_user_id: Option<UserId>,
    /// Which import added it.
    pub created_by_import_batch_id: Option<ImportBatchId>,
    /// The bounce, message or thread that caused it.
    pub evidence_ref: Option<String>,
    /// Added.
    pub created_at: DateTime<Utc>,
    /// Removed, for a soft-deleted entry.
    pub removed_at: Option<DateTime<Utc>>,
    /// Why it was removed.
    pub removal_reason: Option<String>,
}

macro_rules! suppression_columns {
    () => {
        "id, workspace_id, entry_type, value, value_sha256, include_subdomains, reason, source, \
         scope, campaign_id, unsuppressible, created_by_user_id, created_by_import_batch_id, \
         evidence_ref, created_at, removed_at, removal_reason"
    };
}

/// The reasons the recipient owns, which an operator may never reverse.
///
/// Mirrors `suppression_entry_unsuppressible_chk`. Kept in Rust as well so the
/// API can refuse with `403 unsuppression_forbidden` and an explanation,
/// instead of surfacing a constraint violation.
#[must_use]
pub fn is_unsuppressible(reason: &str) -> bool {
    matches!(reason, "complaint" | "unsubscribe")
}

/// The `drop_reason` code a suppression hit is reported as.
///
/// This is the mapping that makes a suppressed import row *clickable*: the
/// reconciliation shows the bucket, the bucket names the reason, the reason
/// names the entry.
#[must_use]
pub fn drop_reason_for(reason: &str) -> &'static str {
    match reason {
        "unsubscribe" => "SUPPRESSED_UNSUB",
        "complaint" => "SUPPRESSED_COMPLAINT",
        "hard_bounce" => "SUPPRESSED_BOUNCE",
        _ => "SUPPRESSED_BLOCKLIST",
    }
}

/// Add an entry.
///
/// Idempotent: the partial unique indexes mean a second identical entry is a
/// no-op, and the existing row is returned rather than an error, because
/// "already suppressed" is the desired end state either way.
#[allow(
    clippy::too_many_arguments,
    reason = "an entry carries its evidence — who, why, from which import, with what proof — \
              and a struct would let a call site omit one silently"
)]
pub async fn add(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SuppressionEntryId,
    entry_type: &str,
    value: Option<&str>,
    value_sha256: Option<&[u8]>,
    include_subdomains: bool,
    reason: &str,
    source: Option<&str>,
    scope: &str,
    campaign_id: Option<CampaignId>,
    created_by: Option<UserId>,
    import_batch: Option<ImportBatchId>,
    evidence_ref: Option<&str>,
    now: DateTime<Utc>,
) -> Result<SuppressionRow, DbError> {
    let inserted = sqlx::query_as::<_, SuppressionRow>(concat!(
        "insert into suppression_entry (id, workspace_id, entry_type, value, value_sha256, \
             include_subdomains, reason, source, scope, campaign_id, unsuppressible, \
             created_by_user_id, created_by_import_batch_id, evidence_ref, created_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         on conflict do nothing returning ",
        suppression_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(entry_type)
    .bind(value)
    .bind(value_sha256)
    .bind(include_subdomains)
    .bind(reason)
    .bind(source)
    .bind(scope)
    .bind(campaign_id.map(|id| id.as_uuid()))
    .bind(is_unsuppressible(reason))
    .bind(created_by.map(|id| id.as_uuid()))
    .bind(import_batch.map(|id| id.as_uuid()))
    .bind(evidence_ref)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(row) = inserted {
        return Ok(row);
    }
    // The conflict target depends on the entry type, so the re-read does too.
    let existing = sqlx::query_as::<_, SuppressionRow>(concat!(
        "select ",
        suppression_columns!(),
        " from suppression_entry \
          where workspace_id = $1 and removed_at is null \
            and ((entry_type = $2 and value is not distinct from $3) \
                 or (entry_type = 'hash' and $2 = 'hash' and value_sha256 = $4)) \
          limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(entry_type)
    .bind(value)
    .bind(value_sha256)
    .fetch_optional(conn)
    .await?;
    existing.ok_or(DbError::NotFound {
        entity: "suppression_entry",
    })
}

/// Why a removal did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalOutcome {
    /// Removed.
    Removed,
    /// The entry is the recipient's decision and is not the operator's to
    /// reverse.
    Refused,
    /// No such live entry.
    NotFound,
}

/// Remove an entry, with a mandatory reason.
pub async fn remove(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SuppressionEntryId,
    removal_reason: &str,
    removed_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<RemovalOutcome, DbError> {
    let found: Option<(bool,)> = sqlx::query_as(
        "select unsuppressible from suppression_entry \
          where workspace_id = $1 and id = $2 and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    let Some((unsuppressible,)) = found else {
        return Ok(RemovalOutcome::NotFound);
    };
    if unsuppressible {
        return Ok(RemovalOutcome::Refused);
    }
    let result = sqlx::query(
        "update suppression_entry set removed_at = $3, removal_reason = $4, \
                removed_by_user_id = $5 \
          where workspace_id = $1 and id = $2 and removed_at is null and unsuppressible = false",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .bind(removal_reason)
    .bind(removed_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(if result.rows_affected() > 0 {
        RemovalOutcome::Removed
    } else {
        RemovalOutcome::NotFound
    })
}

/// One address being checked against the list.
#[derive(Debug, Clone, Default)]
pub struct Candidate {
    /// The caller's own key — a lead id, a row number, anything. Echoed back on
    /// the hit so the caller can attribute it without a second lookup.
    pub key: String,
    /// `sha256(email_normalized)`.
    pub email_sha256: Option<Vec<u8>>,
    /// The address's own domain.
    pub email_domain: Option<String>,
    /// The lead's company domain.
    pub company_domain: Option<String>,
}

/// A suppression that applies to a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The caller's key.
    pub key: String,
    /// The entry that matched. `None` for an instance-level entry, which is not
    /// a workspace object and must not be linkable from a tenant surface.
    pub entry_id: Option<SuppressionEntryId>,
    /// `email`, `hash`, `domain` or `company`.
    pub entry_type: String,
    /// The stored reason.
    pub reason: String,
    /// The `drop_reason` code this is reported as.
    pub drop_reason_code: &'static str,
    /// The matched value, for display. Never the plaintext of a hash-only
    /// entry, because there is none.
    pub value: Option<String>,
    /// Whether the entry is instance-level.
    pub instance_level: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct HitRow {
    key: String,
    entry_id: SuppressionEntryId,
    entry_type: String,
    reason: String,
    value: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct InstanceHitRow {
    key: String,
    entry_type: String,
    reason: String,
    value: Option<String>,
}

/// Check a batch of candidates against the workspace list and the instance
/// list, in two round trips regardless of how many candidates there are.
///
/// Returns at most one hit per candidate, the most specific one: an address
/// entry outranks a domain entry, which outranks a company entry. The
/// operator sees the narrowest true reason rather than the first one the
/// planner happened to find.
pub async fn check(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    candidates: &[Candidate],
    campaign: Option<CampaignId>,
) -> Result<Vec<Hit>, DbError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<String> = candidates.iter().map(|c| c.key.clone()).collect();
    let hashes: Vec<Vec<u8>> = candidates
        .iter()
        .map(|c| c.email_sha256.clone().unwrap_or_default())
        .collect();
    let email_domains: Vec<String> = candidates
        .iter()
        .map(|c| c.email_domain.clone().unwrap_or_default())
        .collect();
    let company_domains: Vec<String> = candidates
        .iter()
        .map(|c| c.company_domain.clone().unwrap_or_default())
        .collect();

    let rows: Vec<HitRow> = sqlx::query_as(
        "with candidate as ( \
             select * from unnest($2::text[], $3::bytea[], $4::text[], $5::text[]) \
                 as c(key, hash, email_domain, company_domain)) \
         select distinct on (c.key) c.key, e.id as entry_id, e.entry_type, e.reason, e.value \
           from candidate c \
           join suppression_entry e \
             on e.workspace_id = $1 and e.removed_at is null \
            and (e.scope = 'workspace' or e.campaign_id = $6) \
            and ( \
                 (e.entry_type in ('email', 'hash') and octet_length(c.hash) = 32 \
                  and e.value_sha256 = c.hash) \
              or (e.entry_type = 'domain' and c.email_domain <> '' \
                  and (e.value = c.email_domain \
                       or (e.include_subdomains and c.email_domain like '%.' || e.value))) \
              or (e.entry_type = 'company' and c.company_domain <> '' \
                  and (e.value = c.company_domain \
                       or (e.include_subdomains and c.company_domain like '%.' || e.value)))) \
          order by c.key, \
                   case e.entry_type when 'email' then 0 when 'hash' then 1 \
                                     when 'domain' then 2 else 3 end, \
                   e.created_at",
    )
    .bind(workspace.as_uuid())
    .bind(&keys)
    .bind(&hashes)
    .bind(&email_domains)
    .bind(&company_domains)
    .bind(campaign.map(|id| id.as_uuid()))
    .fetch_all(&mut *conn)
    .await?;

    let mut hits: Vec<Hit> = rows
        .into_iter()
        .map(|row| Hit {
            key: row.key,
            entry_id: Some(row.entry_id),
            drop_reason_code: drop_reason_for(&row.reason),
            entry_type: row.entry_type,
            reason: row.reason,
            value: row.value,
            instance_level: false,
        })
        .collect();

    // The instance list. A tenant cannot see the rows, only that one applied —
    // which is why this is a separate query returning no id.
    // outhey:cross-tenant-ok instance_suppression_entry is an instance-admin
    // object by design (see its rls_exempt_table registration); no tenant data
    // crosses, and only the fact of a match is returned.
    let instance: Vec<InstanceHitRow> = sqlx::query_as(
        "with candidate as ( \
             select * from unnest($1::text[], $2::bytea[], $3::text[], $4::text[]) \
                 as c(key, hash, email_domain, company_domain)) \
         select distinct on (c.key) c.key, i.entry_type, i.reason, i.domain as value \
           from candidate c \
           join instance_suppression_entry i \
             on i.removed_at is null \
            and ((i.entry_type = 'hash' and octet_length(c.hash) = 32 \
                  and i.value_sha256 = c.hash) \
              or (i.entry_type = 'domain' and i.domain <> '' \
                  and (i.domain = c.email_domain or i.domain = c.company_domain))) \
          order by c.key, case i.entry_type when 'hash' then 0 else 1 end, i.created_at",
    )
    .bind(&keys)
    .bind(&hashes)
    .bind(&email_domains)
    .bind(&company_domains)
    .fetch_all(conn)
    .await?;

    for row in instance {
        // Instance entries outrank the workspace list, so they replace rather
        // than append.
        hits.retain(|hit| hit.key != row.key);
        hits.push(Hit {
            key: row.key,
            entry_id: None,
            drop_reason_code: drop_reason_for(&row.reason),
            entry_type: row.entry_type,
            reason: row.reason,
            value: row.value,
            instance_level: true,
        });
    }
    Ok(hits)
}

/// The workspace's suppression list, keyset-paginated on `(created_at, id)`.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    entry_type: Option<&str>,
    reason: Option<&str>,
    q: Option<&str>,
    after: Option<(DateTime<Utc>, SuppressionEntryId)>,
    limit: i64,
) -> Result<Vec<SuppressionRow>, DbError> {
    sqlx::query_as::<_, SuppressionRow>(concat!(
        "select ",
        suppression_columns!(),
        " from suppression_entry \
          where workspace_id = $1 and removed_at is null \
            and ($2::text is null or entry_type = $2) \
            and ($3::text is null or reason = $3) \
            and ($4::text is null or value like '%' || lower($4) || '%') \
            and ($5::timestamptz is null or (created_at, id) < ($5, $6)) \
          order by created_at desc, id desc limit $7"
    ))
    .bind(workspace.as_uuid())
    .bind(entry_type)
    .bind(reason)
    .bind(q)
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many live entries, by reason — the settings screen's summary.
pub async fn counts_by_reason(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as(
        "select reason, count(*) from suppression_entry \
          where workspace_id = $1 and removed_at is null group by reason order by reason",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One entry by id, live or removed — the audit read.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SuppressionEntryId,
) -> Result<Option<SuppressionRow>, DbError> {
    sqlx::query_as::<_, SuppressionRow>(concat!(
        "select ",
        suppression_columns!(),
        " from suppression_entry where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recipients_own_decisions_are_the_unsuppressible_ones() {
        assert!(is_unsuppressible("complaint"));
        assert!(is_unsuppressible("unsubscribe"));
        assert!(!is_unsuppressible("hard_bounce"));
        assert!(!is_unsuppressible("manual"));
        assert!(!is_unsuppressible("role_address"));
    }

    #[test]
    fn every_reason_maps_to_a_seeded_drop_reason_code() {
        // The codes seeded by 0090_lead_extensions_lookup.sql.
        let seeded = [
            "SUPPRESSED_BLOCKLIST",
            "SUPPRESSED_UNSUB",
            "SUPPRESSED_BOUNCE",
            "SUPPRESSED_COMPLAINT",
        ];
        for reason in [
            "hard_bounce",
            "complaint",
            "unsubscribe",
            "manual",
            "role_address",
            "invalid_syntax",
            "domain_suppressed",
            "global_do_not_contact",
            "hostile_reply",
        ] {
            assert!(seeded.contains(&drop_reason_for(reason)), "{reason}");
        }
        assert_eq!(drop_reason_for("unsubscribe"), "SUPPRESSED_UNSUB");
        assert_eq!(drop_reason_for("complaint"), "SUPPRESSED_COMPLAINT");
        assert_eq!(drop_reason_for("hard_bounce"), "SUPPRESSED_BOUNCE");
    }
}
