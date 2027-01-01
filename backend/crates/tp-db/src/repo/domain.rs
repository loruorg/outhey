//! Queries and row structs for the `domain` aggregate.
//!
//! Covers `domain`, `domain_dkim_key`, `domain_record_expectation`,
//! `dns_check_run`, `dns_check`, `dns_check_finding`, `dns_check_observation`
//! and the two catalogues (`dns_record_kind`, `dns_finding_code`) plus the
//! per-workspace severity overrides.
//!
//! # Two rules that show up in nearly every function here
//!
//! 1. **`workspace_id = $1` is the first predicate**, even though forced RLS
//!    would filter the row anyway (repo/mod.rs, design-backend §6.5). The
//!    catalogues are the exception: they are registered in `rls_exempt_table`
//!    and carry no tenant column at all.
//! 2. **A record expectation is retired, never deleted.** `dns_check` rows
//!    point at the expectation they were evaluated against, and a check whose
//!    expectation vanished cannot be explained to an operator afterwards.
//!
//! # Identifiers
//!
//! `tp_domain::ids` names `DomainId` and `DnsCheckId`. The sub-rows of this
//! aggregate — a DKIM key, a generated record, a verification run, a finding,
//! a per-resolver observation — have no id type there yet, and `ids.rs` is a
//! shared file this package does not own (SPEC.md §5.0 rule 1). They are
//! defined here with [`crate::sub_id`], which produces the same shape as
//! `define_id!`. **Integrator note:** when `tp_domain::ids` grows these types,
//! delete the `sub_id!` blocks and re-export from there instead; no call site
//! changes.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{DnsCheckId, DomainId, JobId, ProviderTenantId, UserId, WorkspaceId};

use crate::error::DbError;

/// Define a UUIDv7 newtype for a row that `tp_domain::ids` does not name yet.
///
/// Same guarantees as `tp_domain::ids::define_id!`: v7 so it sorts by creation
/// time, `sqlx(transparent)` so it binds and decodes as a bare `uuid`, and a
/// `Default` that mints a fresh id rather than the nil UUID — a "default" id
/// that is all zeroes ends up in a column as a real row.
///
/// This exists because `tp-domain/src/ids.rs` is owned by another package and
/// several agents edit this tree in parallel; a bare `Uuid` on a row struct is
/// exactly what it prevents.
#[macro_export]
macro_rules! sub_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(
            Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash,
            serde::Serialize, serde::Deserialize, sqlx::Type,
        )]
        #[serde(transparent)]
        #[sqlx(transparent)]
        pub struct $name(uuid::Uuid);

        impl $name {
            /// Mint a fresh identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(uuid::Uuid::now_v7())
            }

            /// Wrap a uuid that came from the database.
            #[must_use]
            pub const fn from_uuid(uuid: uuid::Uuid) -> Self {
                Self(uuid)
            }

            /// The underlying uuid, for binding.
            #[must_use]
            pub const fn as_uuid(&self) -> uuid::Uuid {
                self.0
            }

            /// Parse a textual uuid.
            pub fn parse(value: &str) -> Result<Self, uuid::Error> {
                uuid::Uuid::parse_str(value).map(Self)
            }
        }

        impl Default for $name {
            /// Mints a fresh id, matching `tp_domain::ids::define_id!`.
            /// Deliberately not the nil UUID: a "default" id that is all
            /// zeroes ends up in a database as a real row.
            fn default() -> Self {
                Self::new()
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(&self.0, f)
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl core::str::FromStr for $name {
            type Err = uuid::Error;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }
    };
}

sub_id!(
    /// One DKIM keypair for one domain, at one selector.
    DkimKeyId
);
sub_id!(
    /// One generated DNS record this domain is expected to publish.
    RecordExpectationId
);
sub_id!(
    /// One sweep of every expectation for one domain.
    DnsCheckRunId
);
sub_id!(
    /// One finding attached to one `dns_check`.
    DnsFindingId
);
sub_id!(
    /// One resolver's answer for one `dns_check`.
    DnsObservationId
);

// ── domain ──────────────────────────────────────────────────────────────────

/// Verification verdict for a whole domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    /// Never checked.
    Unchecked,
    /// Everything required is published and correct.
    Pass,
    /// Published, with something worth fixing.
    Warn,
    /// Something required is missing or wrong.
    Fail,
}

impl DomainStatus {
    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    /// Parse the database spelling. `None` for anything else.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "unchecked" => Some(Self::Unchecked),
            "pass" => Some(Self::Pass),
            "warn" => Some(Self::Warn),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }
}

/// How often this domain is re-verified right now.
///
/// The ladder is `fast` for ten minutes after an edit, `medium` for the next
/// hour, `slow` thereafter (design-ux-flows §2.3.3). The *durations* live in
/// the service, because they are policy; this type is only the stored rung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum CheckCadence {
    /// Just created or just edited.
    Fast,
    /// Settling.
    Medium,
    /// Steady state.
    Slow,
    /// Auto-checking is off for this domain.
    Paused,
}

impl CheckCadence {
    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Medium => "medium",
            Self::Slow => "slow",
            Self::Paused => "paused",
        }
    }
}

/// One row of `domain`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DomainRow {
    /// Primary key.
    pub id: DomainId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The name, always lowercase.
    pub domain: String,
    /// eTLD+1 from the bundled PSL, stored because the DMARC tree walk and the
    /// tracking-subdomain rule both need it hot.
    pub registrable_domain: String,
    /// `sending` | `tracking` | `bounce` | `other`.
    pub purpose: String,
    /// Which generator produced the record set.
    pub provider_preset: String,
    /// Names to check at the provider, independent of any locally held signing keys.
    pub provider_dkim_selectors: Vec<String>,
    /// The tenant this domain belongs to, when it belongs to one.
    pub provider_tenant_id: Option<ProviderTenantId>,
    /// `cloudflare` | `route53` | `rfc2136`, or `None` for manual DNS.
    pub dns_host: Option<String>,
    /// The last verdict.
    pub status: DomainStatus,
    /// Whether the re-check scheduler picks this row up.
    pub auto_check_enabled: bool,
    /// Which rung of the cadence ladder.
    pub check_cadence: CheckCadence,
    /// When the current rung expires.
    pub check_cadence_until: Option<DateTime<Utc>>,
    /// When the scheduler should look at this next.
    pub next_check_at: DateTime<Utc>,
    /// The most recent sweep.
    pub last_check_run_id: Option<DnsCheckRunId>,
    /// When that sweep ran.
    pub last_checked_at: Option<DateTime<Utc>>,
    /// Current rung of the DMARC policy ladder.
    pub dmarc_ladder_stage: String,
    /// Where the operator asked to go.
    pub dmarc_ladder_target: Option<String>,
    /// Days of evidence accrued.
    pub dmarc_ladder_gate_days: i32,
    /// Days of evidence required before advancing.
    pub dmarc_ladder_gate_required: i32,
    /// Why the ladder is not advancing, when it is not.
    pub dmarc_ladder_blocked_reason: Option<String>,
    /// The final SPF mechanism this domain publishes.
    pub spf_qualifier: String,
    /// First send from any mailbox on this domain. Gates the measured ramp skip.
    pub first_send_at: Option<DateTime<Utc>>,
    /// When the domain first passed.
    pub verified_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last mutation.
    pub updated_at: DateTime<Utc>,
}

/// The column list every `domain` read selects.
macro_rules! domain_columns {
    () => {
        "id, workspace_id, domain, registrable_domain, purpose, provider_preset, \
         provider_dkim_selectors, provider_tenant_id, dns_host, status, auto_check_enabled, check_cadence, \
         check_cadence_until, next_check_at, last_check_run_id, last_checked_at, \
         dmarc_ladder_stage, dmarc_ladder_target, dmarc_ladder_gate_days, \
         dmarc_ladder_gate_required, dmarc_ladder_blocked_reason, spf_qualifier, \
         first_send_at, verified_at, created_at, updated_at"
    };
}

/// What [`insert`] needs.
#[derive(Debug, Clone)]
pub struct NewDomain {
    /// The id, minted by the caller so an enqueue can share the transaction.
    pub id: DomainId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// Lowercased name.
    pub domain: String,
    /// eTLD+1.
    pub registrable_domain: String,
    /// `sending` | `tracking` | `bounce` | `other`.
    pub purpose: String,
    /// Which record-set generator to use.
    pub provider_preset: String,
    /// The tenant, when the preset is a hosted one.
    pub provider_tenant_id: Option<ProviderTenantId>,
    /// The DNS host, when the operator connected one.
    pub dns_host: Option<String>,
    /// Who added it.
    pub created_by: Option<UserId>,
}

/// Add a sending domain.
///
/// A duplicate is the partial unique index on `(workspace_id, domain)`, not a
/// check-then-act here.
pub async fn insert(conn: &mut PgConnection, new: &NewDomain) -> Result<DomainRow, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "insert into domain \
           (id, workspace_id, domain, registrable_domain, purpose, provider_preset, \
            provider_tenant_id, dns_host, created_by) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         returning ",
        domain_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(&new.domain)
    .bind(&new.registrable_domain)
    .bind(&new.purpose)
    .bind(&new.provider_preset)
    .bind(new.provider_tenant_id.map(|id| id.as_uuid()))
    .bind(new.dns_host.as_deref())
    .bind(new.created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One domain, by id, inside a workspace.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DomainId,
) -> Result<Option<DomainRow>, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "select ",
        domain_columns!(),
        " from domain where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One domain, by name.
pub async fn find_by_name(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    name: &str,
) -> Result<Option<DomainRow>, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "select ",
        domain_columns!(),
        " from domain where workspace_id = $1 and domain = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(name.to_lowercase())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The domain matrix, worst first.
///
/// `fail` before `warn` before `unchecked` before `pass` is the default sort
/// design-ux-flows §2.3.1 fixes: an operator opens this page because something
/// is broken, and an alphabetical page hides it below the fold.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    status: Option<DomainStatus>,
    query: Option<&str>,
    limit: i64,
) -> Result<Vec<DomainRow>, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "select ",
        domain_columns!(),
        " from domain \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or status = $2) \
            and ($3::text is null or domain like '%' || lower($3) || '%') \
          order by case status when 'fail' then 0 when 'warn' then 1 \
                               when 'unchecked' then 2 else 3 end, domain \
          limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(status.map(DomainStatus::as_str))
    .bind(query)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Domains due for a re-check, nearest deadline first.
// outhey:cross-tenant-ok the DNS re-check scheduler sweeps every workspace under a
// system scope; the caller re-scopes to the row's workspace before writing anything.
pub async fn due_for_check(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<DomainRow>, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "select ",
        domain_columns!(),
        " from domain \
          where auto_check_enabled and deleted_at is null and next_check_at <= $1 \
          order by next_check_at \
          limit $2"
    ))
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move a domain onto a cadence rung and set its next deadline.
pub async fn set_cadence(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DomainId,
    cadence: CheckCadence,
    cadence_until: Option<DateTime<Utc>>,
    next_check_at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update domain set check_cadence = $3, check_cadence_until = $4, \
                next_check_at = $5, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(cadence.as_str())
    .bind(cadence_until)
    .bind(next_check_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record the outcome of a sweep on the domain row.
pub async fn record_check_result(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DomainId,
    run: DnsCheckRunId,
    status: DomainStatus,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update domain \
            set status = $4, last_check_run_id = $3, last_checked_at = $5, \
                verified_at = case when $4 = 'pass' and verified_at is null then $5 \
                                   else verified_at end, \
                updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(run.as_uuid())
    .bind(status.as_str())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Soft-delete a domain, and stop checking it.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DomainId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update domain set deleted_at = $3, auto_check_enabled = false, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// How many live mailboxes sit on each of these domains.
///
/// One query for the whole matrix rather than one per row.
pub async fn mailbox_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[DomainId],
) -> Result<Vec<(DomainId, i64)>, DbError> {
    let uuids: Vec<uuid::Uuid> = ids.iter().map(DomainId::as_uuid).collect();
    sqlx::query_as::<_, (DomainId, i64)>(
        "select domain_id, count(*) from mailbox \
          where workspace_id = $1 and domain_id = any($2) and deleted_at is null \
          group by domain_id",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── generated record set ────────────────────────────────────────────────────

/// One row of `domain_record_expectation`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RecordExpectationRow {
    /// Primary key.
    pub id: RecordExpectationId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The `dns_record_kind` key.
    pub record_kind: String,
    /// `TXT` | `CNAME` | `MX` | `A` | `AAAA` | `HTTPS`.
    pub dns_type: String,
    /// FQDN, never the registrar's `@` shorthand.
    pub host: String,
    /// The value we expect to find.
    pub value: String,
    /// The value pre-split into 255-octet strings, when it needs splitting.
    pub split_value: Vec<String>,
    /// Advisory TTL.
    pub ttl_seconds: Option<i32>,
    /// MX preference.
    pub mx_priority: Option<i32>,
    /// Where the value came from.
    pub source: String,
    /// Who applies it.
    pub managed_by: String,
    /// `replace` | `merge` | `append_only`. SPF is `merge`, always.
    pub merge_policy: String,
    /// Whether a missing record is a failure or a suggestion.
    pub required: bool,
    /// The key this record publishes, for DKIM.
    pub dkim_key_id: Option<DkimKeyId>,
    /// The inputs the generator used, so the value is explainable.
    pub generated_from: serde_json::Value,
    /// Render order.
    pub display_order: i32,
    /// When it stopped being expected.
    pub retired_at: Option<DateTime<Utc>>,
}

/// The columns an expectation read selects.
macro_rules! expectation_columns {
    () => {
        "id, workspace_id, domain_id, record_kind, dns_type, host, value, split_value, \
         ttl_seconds, mx_priority, source, managed_by, merge_policy, required, \
         dkim_key_id, generated_from, display_order, retired_at"
    };
}

/// What [`upsert_expectation`] writes.
#[derive(Debug, Clone)]
pub struct NewRecordExpectation {
    /// The id.
    pub id: RecordExpectationId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The catalogue key.
    pub record_kind: String,
    /// The DNS type.
    pub dns_type: String,
    /// FQDN.
    pub host: String,
    /// Expected value.
    pub value: String,
    /// Pre-split value.
    pub split_value: Vec<String>,
    /// Advisory TTL.
    pub ttl_seconds: Option<i32>,
    /// MX preference; `Some` exactly when `dns_type = "MX"`.
    pub mx_priority: Option<i32>,
    /// Where it came from.
    pub source: String,
    /// `replace` | `merge` | `append_only`.
    pub merge_policy: String,
    /// Whether absence is a failure.
    pub required: bool,
    /// The DKIM key, for a `dkim` record.
    pub dkim_key_id: Option<DkimKeyId>,
    /// Generator inputs.
    pub generated_from: serde_json::Value,
    /// Render order.
    pub display_order: i32,
}

/// Write one expectation, or refresh the live one with the same identity.
///
/// The unique index is `(domain_id, record_kind, host, value) where retired_at
/// is null`, so re-running the generator with unchanged inputs is an update
/// rather than a duplicate row — which is what makes regeneration safe to call
/// on every edit.
pub async fn upsert_expectation(
    conn: &mut PgConnection,
    new: &NewRecordExpectation,
) -> Result<RecordExpectationRow, DbError> {
    sqlx::query_as::<_, RecordExpectationRow>(concat!(
        "insert into domain_record_expectation \
           (id, workspace_id, domain_id, record_kind, dns_type, host, value, split_value, \
            ttl_seconds, mx_priority, source, merge_policy, required, dkim_key_id, \
            generated_from, display_order) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
         on conflict (domain_id, record_kind, host, value) where retired_at is null \
         do update set ttl_seconds = excluded.ttl_seconds, \
                       split_value = excluded.split_value, \
                       mx_priority = excluded.mx_priority, \
                       merge_policy = excluded.merge_policy, \
                       required = excluded.required, \
                       dkim_key_id = excluded.dkim_key_id, \
                       generated_from = excluded.generated_from, \
                       display_order = excluded.display_order, \
                       updated_at = now() \
         returning ",
        expectation_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.domain_id.as_uuid())
    .bind(&new.record_kind)
    .bind(&new.dns_type)
    .bind(&new.host)
    .bind(&new.value)
    .bind(&new.split_value)
    .bind(new.ttl_seconds)
    .bind(new.mx_priority)
    .bind(&new.source)
    .bind(&new.merge_policy)
    .bind(new.required)
    .bind(new.dkim_key_id.map(|id| id.as_uuid()))
    .bind(&new.generated_from)
    .bind(new.display_order)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Every live expectation for a domain, in render order.
pub async fn expectations(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
) -> Result<Vec<RecordExpectationRow>, DbError> {
    sqlx::query_as::<_, RecordExpectationRow>(concat!(
        "select ",
        expectation_columns!(),
        " from domain_record_expectation \
          where workspace_id = $1 and domain_id = $2 and retired_at is null \
          order by display_order, host"
    ))
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Retire every live expectation for a domain that is not in `keep`.
///
/// Called after regeneration: a record the generator no longer produces stops
/// being expected, but the row survives so old `dns_check` rows still resolve.
pub async fn retire_expectations_except(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    keep: &[RecordExpectationId],
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let uuids: Vec<uuid::Uuid> = keep.iter().map(RecordExpectationId::as_uuid).collect();
    let result = sqlx::query(
        "update domain_record_expectation set retired_at = $4, updated_at = now() \
          where workspace_id = $1 and domain_id = $2 and retired_at is null \
            and not (id = any($3))",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(&uuids)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

// ── DKIM keys ───────────────────────────────────────────────────────────────

/// A warning can describe an existing DMARC policy. Keep the policy with its status.
#[derive(sqlx::FromRow, Debug)]
pub struct DnsVerdict {
    /// The unmodified check status.
    pub status: String,
    /// The DMARC policy, when present.
    pub policy: Option<String>,
}

/// Use the last completed sweep for the current domain settings only.
/// A DKIM pass needs evidence from a resolver for every selector.
pub async fn current_verdict(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    kind: &str,
) -> Result<Option<DnsVerdict>, DbError> {
    sqlx::query_as(
        "select c.status, lower(c.parse_tree->>'policy') as policy from dns_check c
          join domain d on d.id = c.domain_id and d.workspace_id = c.workspace_id
           and d.last_check_run_id = c.run_id
         where d.workspace_id = $1 and d.id = $2 and c.record_kind = $3
           and d.deleted_at is null
           and ($3 <> 'dkim' or c.status <> 'pass' or
                (c.resolver_count > 0 and c.resolver_agreement = c.resolver_count
                 and jsonb_array_length(c.parse_tree->'selectors') > 0))
         order by c.checked_at desc limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(kind)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Changing selectors invalidates the last sweep, including for preflight.
/// Never reuse a passing verdict from a previous provider configuration.
pub async fn set_provider_selectors(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DomainId,
    selectors: &[String],
) -> Result<Option<DomainRow>, DbError> {
    sqlx::query_as::<_, DomainRow>(concat!(
        "update domain set provider_dkim_selectors = $3, last_check_run_id = null,
          last_checked_at = null, status = 'unchecked', verified_at = null,
          next_check_at = now(), updated_at = now()
         where workspace_id = $1 and id = $2 and deleted_at is null and purpose = 'sending'
         returning ",
        domain_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(selectors)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A check must not overwrite a newer DNS sweep or a change made during DNS I/O.
pub async fn lock_sweep(conn: &mut PgConnection, row: &DomainRow) -> Result<bool, DbError> {
    let id = sqlx::query_scalar::<_, DomainId>(
        "select id from domain where workspace_id = $1 and id = $2 and deleted_at is null
          and provider_dkim_selectors = $3 and last_check_run_id is not distinct from $4 for update"
    )
    .bind(row.workspace_id.as_uuid())
    .bind(row.id.as_uuid())
    .bind(&row.provider_dkim_selectors)
    .bind(row.last_check_run_id.map(|id| id.as_uuid()))
    .fetch_optional(conn)
    .await?;
    Ok(id.is_some())
}

/// One row of `domain_dkim_key`, **without** the private half.
///
/// The private half is never selected by a list or detail read. It has exactly
/// one reader, [`load_signing_key`], and the column comment in
/// `0080_domains.sql` names that function.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DkimKeyRow {
    /// Primary key.
    pub id: DkimKeyId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The selector this key signs with.
    pub selector: String,
    /// `rsa` | `ed25519`.
    pub algorithm: String,
    /// Modulus size for RSA.
    pub bits: Option<i32>,
    /// Base64 SPKI.
    pub public_key: String,
    /// The whole `v=DKIM1; …` value.
    pub public_txt: String,
    /// The value pre-split into 255-octet strings.
    pub split_txt: Vec<String>,
    /// Where the key came from.
    pub key_origin: String,
    /// Rung of the rotation ladder.
    pub rotation_state: String,
    /// When the published record was first seen.
    pub published_seen_at: Option<DateTime<Utc>>,
    /// When it verified.
    pub verified_at: Option<DateTime<Utc>>,
    /// When it became the signing key.
    pub activated_at: Option<DateTime<Utc>>,
    /// The TTL-aware barrier: no cutover before this.
    pub cutover_not_before: Option<DateTime<Utc>>,
    /// When the previous key may be dropped.
    pub retire_after: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// The public columns of a DKIM key.
macro_rules! dkim_columns {
    () => {
        "id, workspace_id, domain_id, selector, algorithm, bits, public_key, public_txt, \
         split_txt, key_origin, rotation_state, published_seen_at, verified_at, \
         activated_at, cutover_not_before, retire_after, created_at"
    };
}

/// The four-column encrypted group for a DKIM private half.
///
/// Never a bare blob: the AAD binds the ciphertext to
/// `workspace_id || 'domain_dkim_key' || 'private_key' || id`, so a row copied
/// between domains fails to decrypt rather than silently signing for the wrong
/// tenant.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    /// The AEAD output.
    pub ciphertext: Vec<u8>,
    /// The 24-byte XChaCha20-Poly1305 nonce.
    pub nonce: Vec<u8>,
    /// The master key version: `v1`, `v2`, …
    pub key_id: String,
    /// Always `xchacha20poly1305` today; stored so a future algorithm is a data
    /// migration rather than a guess.
    pub alg: String,
}

impl SealedSecret {
    /// The algorithm every column check in the schema currently permits.
    pub const DEFAULT_ALG: &'static str = "xchacha20poly1305";

    /// Build a sealed secret with the default algorithm.
    #[must_use]
    pub fn new(ciphertext: Vec<u8>, nonce: Vec<u8>, key_id: impl Into<String>) -> Self {
        Self {
            ciphertext,
            nonce,
            key_id: key_id.into(),
            alg: Self::DEFAULT_ALG.to_owned(),
        }
    }
}

impl core::fmt::Debug for SealedSecret {
    /// Never prints key material, not even a prefix.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedSecret")
            .field("key_id", &self.key_id)
            .field("alg", &self.alg)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// What [`insert_dkim_key`] writes.
#[derive(Debug, Clone)]
pub struct NewDkimKey {
    /// The id.
    pub id: DkimKeyId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The selector.
    pub selector: String,
    /// `rsa` | `ed25519`.
    pub algorithm: String,
    /// Modulus size, `Some` exactly for RSA.
    pub bits: Option<i32>,
    /// Base64 SPKI.
    pub public_key: String,
    /// The whole TXT value.
    pub public_txt: String,
    /// Pre-split TXT value.
    pub split_txt: Vec<String>,
    /// The sealed private half, or `None` for a provider-managed key.
    pub private: Option<SealedSecret>,
    /// `generated_here` | `provider_managed` | `operator_imported`.
    pub key_origin: String,
    /// Who asked.
    pub created_by: Option<UserId>,
}

/// Write a DKIM key.
pub async fn insert_dkim_key(
    conn: &mut PgConnection,
    new: &NewDkimKey,
) -> Result<DkimKeyRow, DbError> {
    sqlx::query_as::<_, DkimKeyRow>(concat!(
        "insert into domain_dkim_key \
           (id, workspace_id, domain_id, selector, algorithm, bits, public_key, public_txt, \
            split_txt, private_key_ciphertext, private_key_nonce, private_key_key_id, \
            private_key_alg, key_origin, created_by) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
         returning ",
        dkim_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.domain_id.as_uuid())
    .bind(&new.selector)
    .bind(&new.algorithm)
    .bind(new.bits)
    .bind(&new.public_key)
    .bind(&new.public_txt)
    .bind(&new.split_txt)
    .bind(new.private.as_ref().map(|p| p.ciphertext.clone()))
    .bind(new.private.as_ref().map(|p| p.nonce.clone()))
    .bind(new.private.as_ref().map(|p| p.key_id.clone()))
    .bind(new.private.as_ref().map(|p| p.alg.clone()))
    .bind(&new.key_origin)
    .bind(new.created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Only provider observations may change in place. A DNS response must never
/// replace local signing material or promote a key to the active signing slot.
pub async fn note_provider_key(
    conn: &mut PgConnection,
    key: &NewDkimKey,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    let found = sqlx::query(
        "update domain_dkim_key set public_key = $4, public_txt = $5, split_txt = $6,
          algorithm = $7, bits = $8, verified_at = $9, updated_at = $9
         where workspace_id = $1 and domain_id = $2 and selector = $3
           and key_origin = 'provider_managed' and rotation_state = 'verified'",
    )
    .bind(key.workspace_id.as_uuid())
    .bind(key.domain_id.as_uuid())
    .bind(&key.selector)
    .bind(&key.public_key)
    .bind(&key.public_txt)
    .bind(&key.split_txt)
    .bind(&key.algorithm)
    .bind(key.bits)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    if found.rows_affected() == 0 {
        let saved = insert_dkim_key(conn, key).await?;
        advance_dkim_state(conn, key.workspace_id, saved.id, "published_pending", at).await?;
        advance_dkim_state(conn, key.workspace_id, saved.id, "verified", at).await?;
    }
    Ok(())
}

/// A provider observation is current only while its key is still verified.
/// Earlier DNS runs retain their own evidence after a rotation or removal.
pub async fn clear_provider_observations(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    keep: &[String],
) -> Result<(), DbError> {
    sqlx::query(
        "delete from domain_dkim_key where workspace_id = $1 and domain_id = $2
          and key_origin = 'provider_managed' and rotation_state = 'verified'
          and not (selector = any($3))",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(keep)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every DKIM key for a domain, public halves only.
pub async fn dkim_keys(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
) -> Result<Vec<DkimKeyRow>, DbError> {
    sqlx::query_as::<_, DkimKeyRow>(concat!(
        "select ",
        dkim_columns!(),
        " from domain_dkim_key where workspace_id = $1 and domain_id = $2 \
          order by created_at desc"
    ))
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The sealed private half of the active signing key for a domain.
///
/// **The only reader of `private_key_ciphertext` in the codebase.** `None` when
/// the domain has no active key, or when the active key is provider-managed and
/// so has no private half here.
pub async fn load_signing_key(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
) -> Result<Option<(DkimKeyId, String, SealedSecret)>, DbError> {
    type Raw = (
        DkimKeyId,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
    );
    let row: Option<Raw> = sqlx::query_as(
        "select id, selector, private_key_ciphertext, private_key_nonce, \
                private_key_key_id, private_key_alg \
           from domain_dkim_key \
          where workspace_id = $1 and domain_id = $2 and rotation_state = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .fetch_optional(conn)
    .await?;

    let Some((id, selector, Some(ciphertext), Some(nonce), Some(key_id), Some(alg))) = row else {
        return Ok(None);
    };
    Ok(Some((
        id,
        selector,
        SealedSecret {
            ciphertext,
            nonce,
            key_id,
            alg,
        },
    )))
}

/// Advance a key along the rotation ladder.
///
/// The ordering rule is a database trigger (`tp_dkim_rotation_guard`), not a
/// check here: rotation performed out of order drops mail, and a service-level
/// check is one forgotten call site away from being bypassed. An out-of-order
/// transition surfaces as [`DbError::Check`].
pub async fn advance_dkim_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DkimKeyId,
    to_state: &str,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update domain_dkim_key \
            set rotation_state = $3, \
                published_seen_at = case when $3 = 'published_pending' \
                                         then $4 else published_seen_at end, \
                verified_at  = case when $3 = 'verified' then $4 else verified_at end, \
                activated_at = case when $3 = 'active'   then $4 else activated_at end, \
                retired_at   = case when $3 = 'retired'  then $4 else retired_at end, \
                updated_at = now() \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(to_state)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Set the TTL-aware barrier before a cutover.
///
/// Computed from the **observed** TTL of the record being replaced, so the copy
/// can say "your previous record had a 1-hour TTL" rather than a generic 48
/// hours (design-ux-flows §2.3.3).
pub async fn set_cutover_barrier(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DkimKeyId,
    not_before: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update domain_dkim_key set cutover_not_before = $3, updated_at = now() \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(not_before)
    .execute(conn)
    .await?;
    Ok(())
}

// ── verification runs ───────────────────────────────────────────────────────

/// One row of `dns_check_run`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DnsCheckRunRow {
    /// Primary key.
    pub id: DnsCheckRunId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// What caused this sweep.
    pub trigger: String,
    /// Whether the DNSBL sweep and live self-test ran.
    pub deep: bool,
    /// Start.
    pub started_at: DateTime<Utc>,
    /// End, once there is one.
    pub finished_at: Option<DateTime<Utc>>,
    /// The verdict.
    pub overall: String,
    /// Findings that passed.
    pub pass_count: i32,
    /// Informational findings.
    pub info_count: i32,
    /// Warnings.
    pub warn_count: i32,
    /// Failures.
    pub fail_count: i32,
    /// EDNS0 size, TCP fallback, DNSSEC — the resolver strip.
    pub resolver_summary: serde_json::Value,
    /// Which resolvers answered.
    pub resolvers_used: Vec<String>,
    /// Whether anything differed from the previous sweep.
    pub changed_anything: bool,
}

/// The columns a run read selects.
macro_rules! run_columns {
    () => {
        "id, workspace_id, domain_id, trigger, deep, started_at, finished_at, overall, \
         pass_count, info_count, warn_count, fail_count, resolver_summary, \
         resolvers_used, changed_anything"
    };
}

/// Open a verification run.
#[allow(
    clippy::too_many_arguments,
    reason = "the run header's own columns; a builder here would be written once and \
              read never"
)]
pub async fn start_run(
    conn: &mut PgConnection,
    id: DnsCheckRunId,
    workspace: WorkspaceId,
    domain: DomainId,
    trigger: &str,
    deep: bool,
    job: Option<JobId>,
    requested_by: Option<UserId>,
) -> Result<DnsCheckRunRow, DbError> {
    sqlx::query_as::<_, DnsCheckRunRow>(concat!(
        "insert into dns_check_run \
           (id, workspace_id, domain_id, trigger, deep, job_id, requested_by) \
         values ($1,$2,$3,$4,$5,$6,$7) returning ",
        run_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(trigger)
    .bind(deep)
    .bind(job.map(|id| id.as_uuid()))
    .bind(requested_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// The severity tallies a run finished with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SeverityTally {
    /// Findings that passed.
    pub pass: i32,
    /// Informational findings.
    pub info: i32,
    /// Warnings.
    pub warn: i32,
    /// Failures.
    pub fail: i32,
}

impl SeverityTally {
    /// Count one finding by its severity string.
    ///
    /// An unknown severity is ignored rather than panicking: the catalogue is
    /// operator-extendable, so an unrecognised string is data, not a defect
    /// worth aborting a sweep for.
    pub fn record(&mut self, severity: &str) {
        match severity {
            "pass" => self.pass = self.pass.saturating_add(1),
            "info" => self.info = self.info.saturating_add(1),
            "warn" => self.warn = self.warn.saturating_add(1),
            "fail" => self.fail = self.fail.saturating_add(1),
            _ => {}
        }
    }

    /// The domain-level verdict these tallies imply.
    ///
    /// Any failure fails; otherwise any warning warns; otherwise, if anything
    /// at all was observed, it passes. **Nothing observed stays `unchecked`**,
    /// because a sweep that queried nothing has verified nothing — rendering
    /// that as `pass` is the "reads healthy while broken" failure mode this
    /// whole slice exists to kill.
    #[must_use]
    pub const fn verdict(self) -> DomainStatus {
        if self.fail > 0 {
            DomainStatus::Fail
        } else if self.warn > 0 {
            DomainStatus::Warn
        } else if self.pass > 0 || self.info > 0 {
            DomainStatus::Pass
        } else {
            DomainStatus::Unchecked
        }
    }
}

/// Close a verification run.
#[allow(
    clippy::too_many_arguments,
    reason = "the run footer's own columns, written once at the end of a sweep"
)]
pub async fn finish_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DnsCheckRunId,
    tally: SeverityTally,
    resolvers_used: &[String],
    resolver_summary: &serde_json::Value,
    changed_anything: bool,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update dns_check_run \
            set finished_at = $3, overall = $4, pass_count = $5, info_count = $6, \
                warn_count = $7, fail_count = $8, resolvers_used = $9, \
                resolver_summary = $10, changed_anything = $11 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .bind(tally.verdict().as_str())
    .bind(tally.pass)
    .bind(tally.info)
    .bind(tally.warn)
    .bind(tally.fail)
    .bind(resolvers_used)
    .bind(resolver_summary)
    .bind(changed_anything)
    .execute(conn)
    .await?;
    Ok(())
}

/// A domain's verification runs, newest first.
pub async fn runs(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    limit: i64,
) -> Result<Vec<DnsCheckRunRow>, DbError> {
    sqlx::query_as::<_, DnsCheckRunRow>(concat!(
        "select ",
        run_columns!(),
        " from dns_check_run where workspace_id = $1 and domain_id = $2 \
          order by started_at desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── per-record-kind results ─────────────────────────────────────────────────

/// One row of `dns_check`: one evaluation of one record kind.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DnsCheckRow {
    /// Primary key.
    pub id: DnsCheckId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The sweep.
    pub run_id: DnsCheckRunId,
    /// The catalogue key.
    pub record_kind: String,
    /// The expectation it was measured against, when there was one.
    pub expectation_id: Option<RecordExpectationId>,
    /// The verdict.
    pub status: String,
    /// The record as actually found. Never a bare boolean.
    pub observed_value: Option<String>,
    /// Every answer, when there were several.
    pub observed_records: Vec<String>,
    /// The TTL we saw, which is what the cutover barrier is computed from.
    pub observed_ttl_seconds: Option<i32>,
    /// SPF expansion tree, DMARC tag map, DKIM key parse.
    pub parse_tree: serde_json::Value,
    /// How many resolvers were asked.
    pub resolver_count: i16,
    /// How many agreed.
    pub resolver_agreement: i16,
    /// Generated column: fewer agreed than answered.
    pub propagating: bool,
    /// Whether this differs from the previous sweep.
    pub changed_from_previous: bool,
    /// When.
    pub checked_at: DateTime<Utc>,
}

/// The columns a `dns_check` read selects.
macro_rules! check_columns {
    () => {
        "id, workspace_id, domain_id, run_id, record_kind, expectation_id, status, \
         observed_value, observed_records, observed_ttl_seconds, parse_tree, \
         resolver_count, resolver_agreement, propagating, changed_from_previous, checked_at"
    };
}

/// What [`insert_check`] writes.
#[derive(Debug, Clone)]
pub struct NewDnsCheck {
    /// The id.
    pub id: DnsCheckId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The domain.
    pub domain_id: DomainId,
    /// The sweep.
    pub run_id: DnsCheckRunId,
    /// The catalogue key.
    pub record_kind: String,
    /// The expectation, when there is one.
    pub expectation_id: Option<RecordExpectationId>,
    /// `pass` | `info` | `warn` | `fail` | `unknown` | `not_applicable`.
    pub status: String,
    /// The record as found.
    pub observed_value: Option<String>,
    /// Every answer.
    pub observed_records: Vec<String>,
    /// Observed TTL.
    pub observed_ttl_seconds: Option<i32>,
    /// Structured parse output.
    pub parse_tree: serde_json::Value,
    /// Resolvers asked.
    pub resolver_count: i16,
    /// Resolvers agreeing.
    pub resolver_agreement: i16,
    /// Differs from the previous sweep.
    pub changed_from_previous: bool,
}

/// Write one record-kind evaluation.
pub async fn insert_check(
    conn: &mut PgConnection,
    new: &NewDnsCheck,
) -> Result<DnsCheckId, DbError> {
    sqlx::query(
        "insert into dns_check \
           (id, workspace_id, domain_id, run_id, record_kind, expectation_id, status, \
            observed_value, observed_records, observed_ttl_seconds, parse_tree, \
            resolver_count, resolver_agreement, changed_from_previous) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.domain_id.as_uuid())
    .bind(new.run_id.as_uuid())
    .bind(&new.record_kind)
    .bind(new.expectation_id.map(|id| id.as_uuid()))
    .bind(&new.status)
    .bind(new.observed_value.as_deref())
    .bind(&new.observed_records)
    .bind(new.observed_ttl_seconds)
    .bind(&new.parse_tree)
    .bind(new.resolver_count)
    .bind(new.resolver_agreement)
    .bind(new.changed_from_previous)
    .execute(conn)
    .await?;
    Ok(new.id)
}

/// Every evaluation belonging to a run.
pub async fn checks_for_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: DnsCheckRunId,
) -> Result<Vec<DnsCheckRow>, DbError> {
    sqlx::query_as::<_, DnsCheckRow>(concat!(
        "select ",
        check_columns!(),
        " from dns_check where workspace_id = $1 and run_id = $2 order by record_kind"
    ))
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The previous evaluation of one record kind, for the `changed` flag and for
/// the TTL the cutover barrier is computed from.
pub async fn previous_check(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    record_kind: &str,
) -> Result<Option<DnsCheckRow>, DbError> {
    sqlx::query_as::<_, DnsCheckRow>(concat!(
        "select ",
        check_columns!(),
        " from dns_check \
          where workspace_id = $1 and domain_id = $2 and record_kind = $3 \
          order by checked_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(record_kind)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ── findings ────────────────────────────────────────────────────────────────

/// One row of the finding catalogue, with this workspace's override applied.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingCodeRow {
    /// Stable code, `namespace.name`.
    pub code: String,
    /// Which family it belongs to.
    pub namespace: String,
    /// The severity in force here, after any workspace override.
    pub severity: String,
    /// One short line.
    pub title: String,
    /// One sentence, rendered verbatim.
    pub meaning: String,
    /// The remediation string.
    pub fix: Option<String>,
    /// Whether the evidence is a heuristic, so the finding asks rather than
    /// asserts.
    pub advisory: bool,
    /// Whether a failure here blocks a mailbox from sending.
    pub blocks_readiness: bool,
    /// Whether the operator muted it.
    pub muted: bool,
}

/// The finding catalogue as this workspace sees it.
///
/// One query, not two: the overridden severity and the mute flag are joined
/// here so the evaluator never renders a severity the workspace already argued
/// with.
// outhey:cross-tenant-ok `dns_finding_code` is a seeded instance catalogue registered
// in `rls_exempt_table`; the tenant half is the left-joined override table.
pub async fn finding_catalogue(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<FindingCodeRow>, DbError> {
    sqlx::query_as::<_, FindingCodeRow>(
        "select c.code, c.namespace, \
                coalesce(p.severity_override, c.default_severity) as severity, \
                c.title, c.meaning, c.fix, c.advisory_by_default as advisory, \
                c.blocks_readiness, coalesce(p.muted, false) as muted \
           from dns_finding_code c \
           left join workspace_dns_finding_policy p \
             on p.code = c.code and p.workspace_id = $1 \
          where c.active \
          order by c.namespace, c.code",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What [`insert_finding`] writes.
#[derive(Debug, Clone)]
pub struct NewFinding {
    /// The id.
    pub id: DnsFindingId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The evaluation this belongs to.
    pub dns_check_id: DnsCheckId,
    /// The domain, denormalised so the grouped-by-cause query is one index hit.
    pub domain_id: DomainId,
    /// The catalogue code.
    pub code: String,
    /// The severity in force at evaluation time, snapshotted so history does
    /// not rewrite itself when a policy changes.
    pub severity: String,
    /// Whether it is a question rather than a verdict.
    pub advisory: bool,
    /// Free text detail.
    pub detail: Option<String>,
    /// Structured evidence.
    pub data: serde_json::Value,
    /// `{record_name, record_type, record_value, why, notes[]}`.
    pub remediation: Option<serde_json::Value>,
}

/// Write one finding.
pub async fn insert_finding(conn: &mut PgConnection, new: &NewFinding) -> Result<(), DbError> {
    sqlx::query(
        "insert into dns_check_finding \
           (id, workspace_id, dns_check_id, domain_id, code, severity, advisory, \
            detail, data, remediation) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.dns_check_id.as_uuid())
    .bind(new.domain_id.as_uuid())
    .bind(&new.code)
    .bind(&new.severity)
    .bind(new.advisory)
    .bind(new.detail.as_deref())
    .bind(&new.data)
    .bind(new.remediation.as_ref())
    .execute(conn)
    .await?;
    Ok(())
}

/// One finding, joined to its evaluation, as the API renders it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingRow {
    /// Primary key.
    pub id: DnsFindingId,
    /// The evaluation.
    pub dns_check_id: DnsCheckId,
    /// The catalogue code.
    pub code: String,
    /// The severity in force when it was evaluated.
    pub severity: String,
    /// Question rather than verdict.
    pub advisory: bool,
    /// Free text.
    pub detail: Option<String>,
    /// Structured evidence.
    pub data: serde_json::Value,
    /// Copy-pasteable fix.
    pub remediation: Option<serde_json::Value>,
    /// Which record kind produced it.
    pub record_kind: String,
    /// The record as actually found.
    pub observed_value: Option<String>,
    /// When.
    pub created_at: DateTime<Utc>,
}

/// Every finding produced by a run, worst first.
pub async fn findings_for_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: DnsCheckRunId,
) -> Result<Vec<FindingRow>, DbError> {
    sqlx::query_as::<_, FindingRow>(
        "select f.id, f.dns_check_id, f.code, f.severity, f.advisory, f.detail, f.data, \
                f.remediation, c.record_kind, c.observed_value, f.created_at \
           from dns_check_finding f \
           join dns_check c on c.id = f.dns_check_id \
          where f.workspace_id = $1 and c.run_id = $2 \
          order by case f.severity when 'fail' then 0 when 'warn' then 1 \
                                   when 'info' then 2 else 3 end, f.code",
    )
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Failures grouped by cause across domains.
///
/// This is the `/domains` matrix's "6 domains: SPF record absent" row: one
/// query against the partial index `dns_check_finding_code_idx`.
pub async fn failures_by_cause(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select code, count(distinct domain_id) \
           from dns_check_finding \
          where workspace_id = $1 and created_at >= $2 and severity in ('warn','fail') \
          group by code order by 2 desc, 1",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One resolver's answer for one evaluation.
#[derive(Debug, Clone)]
pub struct NewObservation {
    /// The id.
    pub id: DnsObservationId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The evaluation.
    pub dns_check_id: DnsCheckId,
    /// Which resolver answered.
    pub resolver_key: String,
    /// The exact name queried — this is what makes the doubled-name finding
    /// legible afterwards.
    pub query_name: String,
    /// `TXT` | `CNAME` | `MX` | `A` | `NS`.
    pub query_type: String,
    /// `NOERROR` | `NXDOMAIN` | `SERVFAIL` | `REFUSED` | `TIMEOUT`.
    pub rcode: String,
    /// Every answer string.
    pub answers: Vec<String>,
    /// The TTL as served.
    pub ttl_seconds: Option<i32>,
    /// Round trip.
    pub latency_ms: Option<i32>,
    /// The resolver's own error, when it gave one.
    pub error: Option<String>,
}

/// Record one resolver's answer.
///
/// `on conflict do nothing`: the unique index is `(dns_check_id, resolver_key)`,
/// and a retried sweep must not fail on a row it already wrote.
pub async fn insert_observation(
    conn: &mut PgConnection,
    new: &NewObservation,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into dns_check_observation \
           (id, workspace_id, dns_check_id, resolver_key, query_name, query_type, rcode, \
            answers, ttl_seconds, latency_ms, error) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) \
         on conflict (dns_check_id, resolver_key) do nothing",
    )
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.dns_check_id.as_uuid())
    .bind(&new.resolver_key)
    .bind(&new.query_name)
    .bind(&new.query_type)
    .bind(&new.rcode)
    .bind(&new.answers)
    .bind(new.ttl_seconds)
    .bind(new.latency_ms)
    .bind(new.error.as_deref())
    .execute(conn)
    .await?;
    Ok(())
}

/// One configured resolver.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ResolverRow {
    /// Stable key, written into `dns_check_observation.resolver_key`.
    pub key: String,
    /// Operator-facing label.
    pub label: String,
    /// The server address as text, or `None` to use the host resolver.
    pub address: Option<String>,
    /// The port.
    pub port: i32,
    /// The token-bucket rate this resolver may be queried at.
    pub queries_per_second: f64,
}

/// The resolvers this instance is configured to query, in display order.
///
/// `address::text` rather than a typed `inet`, so this compiles without an
/// optional sqlx feature and the caller parses it once.
// outhey:cross-tenant-ok `dns_resolver` is an instance-level catalogue registered in
// `rls_exempt_table`; it holds no tenant data.
pub async fn enabled_resolvers(conn: &mut PgConnection) -> Result<Vec<ResolverRow>, DbError> {
    sqlx::query_as::<_, ResolverRow>(
        "select key, label, host(address) as address, port, \
                queries_per_second::float8 as queries_per_second \
           from dns_resolver where enabled order by display_order, key",
    )
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_status_round_trips_through_its_database_spelling() {
        for status in [
            DomainStatus::Unchecked,
            DomainStatus::Pass,
            DomainStatus::Warn,
            DomainStatus::Fail,
        ] {
            assert_eq!(DomainStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(DomainStatus::parse("passing"), None);
    }

    #[test]
    fn a_tally_with_any_failure_fails_however_many_passes_there_are() {
        let mut tally = SeverityTally::default();
        for _ in 0..20 {
            tally.record("pass");
        }
        tally.record("fail");
        assert_eq!(tally.verdict(), DomainStatus::Fail);
    }

    #[test]
    fn a_warning_warns_and_does_not_pass() {
        let mut tally = SeverityTally::default();
        tally.record("pass");
        tally.record("warn");
        assert_eq!(tally.verdict(), DomainStatus::Warn);
    }

    #[test]
    fn a_sweep_that_observed_nothing_stays_unchecked_rather_than_passing() {
        // The failure this prevents: a resolver outage produces zero findings
        // and a never-verified domain renders as "pass".
        assert_eq!(SeverityTally::default().verdict(), DomainStatus::Unchecked);
    }

    #[test]
    fn an_unknown_severity_is_ignored_rather_than_counted() {
        let mut tally = SeverityTally::default();
        tally.record("catastrophe");
        assert_eq!(tally, SeverityTally::default());
    }

    #[test]
    fn info_only_is_a_pass_because_something_was_actually_observed() {
        let mut tally = SeverityTally::default();
        tally.record("info");
        assert_eq!(tally.verdict(), DomainStatus::Pass);
    }

    #[test]
    fn a_sealed_secret_never_prints_its_ciphertext() {
        let sealed =
            SealedSecret::new(b"this must never be printed".to_vec(), vec![0_u8; 24], "v1");
        let rendered = format!("{sealed:?}");
        assert!(!rendered.contains("never be printed"));
        assert!(rendered.contains("v1"));
        assert!(rendered.contains("ciphertext_len"));
        assert_eq!(sealed.alg, SealedSecret::DEFAULT_ALG);
    }

    #[test]
    fn sub_ids_sort_by_creation_time_and_round_trip_through_text() {
        let first = DkimKeyId::new();
        let second = DkimKeyId::new();
        assert_ne!(first, second);
        assert!(first < second, "UUIDv7 must sort chronologically");
        assert_eq!(DkimKeyId::parse(&first.to_string()).ok(), Some(first));
    }

    #[test]
    fn cadence_spellings_match_the_migrations_check_constraint() {
        assert_eq!(CheckCadence::Fast.as_str(), "fast");
        assert_eq!(CheckCadence::Medium.as_str(), "medium");
        assert_eq!(CheckCadence::Slow.as_str(), "slow");
        assert_eq!(CheckCadence::Paused.as_str(), "paused");
    }
}
