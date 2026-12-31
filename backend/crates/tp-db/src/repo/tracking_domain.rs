//! Queries and row structs for the `tracking_domain` aggregate.
//!
//! Covers `tracking_domain` and `tracking_domain_check`.
//!
//! # Two rules this module follows
//!
//! 1. **`workspace_id = $1` is the first predicate.** Forced row-level security
//!    would filter the row anyway, but the predicate is visible in the query
//!    text and the policy is not (repo/mod.rs, design-backend §6.5). The one
//!    exception is [`due_for_check`], which is the instance-wide sweep and is
//!    annotated as such.
//! 2. **Uniqueness is the index's job, not a check-then-act here.**
//!    `tracking_domain_hostname_uk` is deliberately *instance-wide*: one ACME
//!    certificate exists per hostname, so two workspaces cannot both own one.
//!    A scoped connection cannot see the other workspace's row, so the only
//!    honest way to detect the collision is to attempt the insert and read the
//!    `23505` back as [`DbError::Conflict`]. The API turns that into a `409`
//!    that says nothing about who holds the name.
//!
//! # Identifiers
//!
//! `tp_domain::ids` names `TrackingDomainId`. A single check row has no id type
//! there and `ids.rs` is a shared file this package does not own (SPEC.md §5.0
//! rule 1), so [`TrackingDomainCheckId`] is defined here with [`crate::sub_id`]
//! exactly as the `domain` aggregate does. **Integrator note:** when
//! `tp_domain::ids` grows the type, delete the `sub_id!` block and re-export
//! from there; no call site changes.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{DomainId, MailboxId, TrackingDomainId, UserId, WorkspaceId};

use crate::error::DbError;

crate::sub_id!(
    /// One recorded observation about one tracking domain: a CNAME lookup, a
    /// well-known fetch, or a certificate inspection.
    TrackingDomainCheckId
);

// ── tracking_domain ─────────────────────────────────────────────────────────

/// One row of `tracking_domain`.
///
/// Field-for-field with `0082_tracking_and_blocklists.sql`, minus `deleted_at`
/// — every read in this module filters it, so a row that exists here is live.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TrackingDomainRow {
    /// Primary key.
    pub id: TrackingDomainId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The sending domain this host must be a subdomain of. Not nullable: the
    /// FK is the structural half of the subdomain rule and the `hostname`
    /// check is the textual half.
    pub domain_id: DomainId,
    /// The tracking host, always lowercase.
    pub hostname: String,
    /// `pending_dns` | `dns_ok` | `issuing_cert` | `active` | `renewing` |
    /// `renewal_failing` | `failed`.
    pub state: String,
    /// Why the state is what it is, when there is a reason worth rendering.
    pub state_reason: Option<String>,
    /// `CNAME` | `A` | `AAAA`.
    pub record_type: String,
    /// What the record must point at for this instance to answer.
    pub expected_target: String,
    /// Served at `/.well-known/tp-tracking-verification`.
    pub verification_token: String,
    /// When DNS last agreed with `expected_target`.
    pub dns_verified_at: Option<DateTime<Utc>>,
    /// When the well-known proof last succeeded. See the module docs of
    /// `tp_app::services::tracking_domain`: this build never fetches a
    /// customer's tracking host, so this stays null.
    pub well_known_verified_at: Option<DateTime<Utc>>,
    /// When verification was last attempted, successful or not.
    pub last_verify_attempt_at: Option<DateTime<Utc>>,
    /// The failure, named. Rendered verbatim to the operator.
    pub verification_failure_reason: Option<String>,
    /// `acme_http01` | `acme_dns01` | `operator_terminated`.
    pub cert_mode: String,
    /// `none` | `issuing` | `issued` | `renewing` | `renewal_failing` |
    /// `expired` | `failed`.
    pub cert_state: String,
    /// When the current certificate was issued.
    pub cert_issued_at: Option<DateTime<Utc>>,
    /// When it expires.
    pub cert_expires_at: Option<DateTime<Utc>>,
    /// Its serial.
    pub cert_serial: Option<String>,
    /// Its issuer.
    pub cert_issuer: Option<String>,
    /// The last issuance or renewal error, structured.
    pub cert_last_error: Option<serde_json::Value>,
    /// When the renewal alert was last sent, so it is sent once.
    pub cert_renewal_alert_sent_at: Option<DateTime<Utc>>,
    /// Operator-terminated mode: the subject observed on the wire.
    pub observed_cert_subject: Option<String>,
    /// Operator-terminated mode: the SANs observed on the wire.
    pub observed_cert_sans: Vec<String>,
    /// Operator-terminated mode: the expiry observed on the wire.
    pub observed_cert_expires_at: Option<DateTime<Utc>>,
    /// Whether the last lookup looked like a CDN or reverse proxy.
    pub proxy_detected: bool,
    /// `definite` (CNAME to a known proxy hostname) or `advisory` (an
    /// address-range match against the bundled, versioned CDN list).
    pub proxy_confidence: Option<String>,
    /// What was actually seen: the proxy hostname, or the address.
    pub proxy_observed_value: Option<String>,
    /// Which version of the bundled CDN list produced an advisory match.
    pub cdn_list_version: Option<String>,
    /// Whether warmup mail carries this host so it gains reputation.
    pub warm_in_warmup: bool,
    /// When the re-check sweep should look at this next.
    pub next_check_at: DateTime<Utc>,
    /// Who registered it.
    pub created_by: Option<UserId>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last mutation.
    pub updated_at: DateTime<Utc>,
}

/// The column list every `tracking_domain` read selects.
macro_rules! tracking_domain_columns {
    () => {
        "id, workspace_id, domain_id, hostname, state, state_reason, record_type, \
         expected_target, verification_token, dns_verified_at, well_known_verified_at, \
         last_verify_attempt_at, verification_failure_reason, cert_mode, cert_state, \
         cert_issued_at, cert_expires_at, cert_serial, cert_issuer, cert_last_error, \
         cert_renewal_alert_sent_at, observed_cert_subject, observed_cert_sans, \
         observed_cert_expires_at, proxy_detected, proxy_confidence, proxy_observed_value, \
         cdn_list_version, warm_in_warmup, next_check_at, created_by, created_at, updated_at"
    };
}

/// What [`insert`] needs.
#[derive(Debug, Clone)]
pub struct NewTrackingDomain {
    /// The id, minted by the caller so an enqueue can share the transaction.
    pub id: TrackingDomainId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The sending domain this host hangs off.
    pub domain_id: DomainId,
    /// Lowercased tracking host.
    pub hostname: String,
    /// `CNAME` | `A` | `AAAA`.
    pub record_type: String,
    /// What the record must point at.
    pub expected_target: String,
    /// 32–128 characters, high entropy.
    pub verification_token: String,
    /// `acme_http01` | `acme_dns01` | `operator_terminated`.
    pub cert_mode: String,
    /// When the first automatic re-check is due.
    pub next_check_at: DateTime<Utc>,
    /// Who registered it.
    pub created_by: Option<UserId>,
}

/// Register a tracking host.
///
/// A duplicate is `tracking_domain_hostname_uk`, which is instance-wide on
/// purpose (see the module docs). It surfaces as [`DbError::Conflict`].
pub async fn insert(
    conn: &mut PgConnection,
    new: &NewTrackingDomain,
) -> Result<TrackingDomainRow, DbError> {
    sqlx::query_as::<_, TrackingDomainRow>(concat!(
        "insert into tracking_domain \
           (id, workspace_id, domain_id, hostname, record_type, expected_target, \
            verification_token, cert_mode, next_check_at, created_by) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         returning ",
        tracking_domain_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.domain_id.as_uuid())
    .bind(&new.hostname)
    .bind(&new.record_type)
    .bind(&new.expected_target)
    .bind(&new.verification_token)
    .bind(&new.cert_mode)
    .bind(new.next_check_at)
    .bind(new.created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One tracking domain, by id, inside a workspace.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackingDomainId,
) -> Result<Option<TrackingDomainRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainRow>(concat!(
        "select ",
        tracking_domain_columns!(),
        " from tracking_domain \
          where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One tracking domain, by hostname, inside a workspace.
///
/// Deliberately workspace-scoped: it answers "have *you* already added this",
/// which is a different question from the instance-wide uniqueness the index
/// enforces. Asking the wider question here would be a cross-tenant read whose
/// only product is the knowledge that somebody else holds the name.
pub async fn find_by_hostname(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    hostname: &str,
) -> Result<Option<TrackingDomainRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainRow>(concat!(
        "select ",
        tracking_domain_columns!(),
        " from tracking_domain \
          where workspace_id = $1 and hostname = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(hostname.to_lowercase())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Filters for [`list`].
#[derive(Debug, Clone, Default)]
pub struct TrackingDomainFilter {
    /// Restrict to one lifecycle state.
    pub state: Option<String>,
    /// Restrict to the hosts hanging off one sending domain.
    pub domain_id: Option<DomainId>,
    /// Keyset anchor: return rows strictly older than this id.
    pub before_id: Option<TrackingDomainId>,
    /// How many rows to fetch. The caller asks for one more than the page so
    /// `has_more` is a fact rather than a guess.
    pub limit: i64,
}

/// A page of tracking domains, newest first.
///
/// Keyset, not offset: ids are UUIDv7 so `id < $anchor` is both a stable
/// ordering and a creation-time ordering, and a row inserted mid-pagination
/// cannot shift a later page.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &TrackingDomainFilter,
) -> Result<Vec<TrackingDomainRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainRow>(concat!(
        "select ",
        tracking_domain_columns!(),
        " from tracking_domain \
          where workspace_id = $1 \
            and deleted_at is null \
            and ($2::text is null or state = $2) \
            and ($3::uuid is null or domain_id = $3) \
            and ($4::uuid is null or id < $4) \
          order by id desc \
          limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(filter.state.as_deref())
    .bind(filter.domain_id.map(|id| id.as_uuid()))
    .bind(filter.before_id.map(|id| id.as_uuid()))
    .bind(filter.limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many live tracking domains this workspace holds.
///
/// Reads `TP_TRACKING_MAX_DOMAINS` against reality; zero is unlimited and the
/// service does not call this then.
pub async fn count_live(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<i64, DbError> {
    sqlx::query_scalar::<_, i64>(
        "select count(*) from tracking_domain \
          where workspace_id = $1 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// What still points at a tracking domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct AttachmentCounts {
    /// Mailboxes whose links would be rewritten through this host.
    pub mailboxes: i64,
    /// Campaign policies naming it.
    pub campaign_policies: i64,
}

impl AttachmentCounts {
    /// Is anything still depending on this host?
    #[must_use]
    pub const fn any(&self) -> bool {
        self.mailboxes > 0 || self.campaign_policies > 0
    }
}

/// Count what would break if this host went away.
///
/// Both foreign keys are `on delete set null`, so a delete would silently
/// detach rather than fail. Silently turning tracking off under a running
/// campaign is worse than refusing the delete, which is why the API asks first.
pub async fn attachment_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackingDomainId,
) -> Result<AttachmentCounts, DbError> {
    sqlx::query_as::<_, AttachmentCounts>(
        "select \
           (select count(*) from mailbox \
             where workspace_id = $1 and tracking_domain_id = $2 and deleted_at is null) \
             as mailboxes, \
           (select count(*) from campaign_policy \
             where workspace_id = $1 and tracking_domain_id = $2) \
             as campaign_policies",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Retire a tracking host.
///
/// Soft: `deleted_at` frees the instance-wide hostname index (it is partial on
/// `deleted_at is null`) while the check history stays readable.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackingDomainId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update tracking_domain set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await
    .map_err(DbError::from)?;
    Ok(result.rows_affected() > 0)
}

/// Attach mailboxes to a tracking host.
///
/// The `mailbox_tracking_domain_guard` trigger refuses a tracking domain from
/// another workspace, so a cross-tenant id is a database error rather than a
/// silent mis-attachment. The `workspace_id = $1` predicate here means the
/// trigger never has to fire in the first place.
pub async fn attach_mailboxes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackingDomainId,
    mailboxes: &[MailboxId],
) -> Result<u64, DbError> {
    if mailboxes.is_empty() {
        return Ok(0);
    }
    let ids: Vec<uuid::Uuid> = mailboxes.iter().map(MailboxId::as_uuid).collect();
    let result = sqlx::query(
        "update mailbox set tracking_domain_id = $2, updated_at = now() \
          where workspace_id = $1 and id = any($3) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(&ids)
    .execute(conn)
    .await
    .map_err(DbError::from)?;
    Ok(result.rows_affected())
}

/// The mailbox ids in this workspace that are **not** on the given sending
/// domain.
///
/// A tracking host must be a subdomain of the domain the mailbox sends from
/// (design-api §4.8.7). Returning the offenders rather than a boolean is what
/// lets the API name them.
pub async fn mailboxes_off_domain(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    mailboxes: &[MailboxId],
) -> Result<Vec<String>, DbError> {
    if mailboxes.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<uuid::Uuid> = mailboxes.iter().map(MailboxId::as_uuid).collect();
    sqlx::query_scalar::<_, String>(
        "select email from mailbox \
          where workspace_id = $1 and id = any($3) and deleted_at is null \
            and (domain_id is null or domain_id <> $2) \
          order by email",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Everything one verification sweep decided.
///
/// One struct rather than eleven parameters: the columns move together and a
/// positional call with this many arguments is how a `proxy_confidence` ends up
/// on the wrong row.
#[derive(Debug, Clone)]
pub struct VerificationOutcome {
    /// The new lifecycle state.
    pub state: String,
    /// Why, when there is a reason worth rendering.
    pub state_reason: Option<String>,
    /// When DNS last agreed. `None` clears it.
    pub dns_verified_at: Option<DateTime<Utc>>,
    /// The attempt's timestamp, recorded whether it succeeded or not.
    pub last_verify_attempt_at: DateTime<Utc>,
    /// The failure, named.
    pub verification_failure_reason: Option<String>,
    /// Whether the answer looked like a CDN or reverse proxy.
    pub proxy_detected: bool,
    /// `definite` | `advisory`. The table's `tracking_domain_proxy_confidence`
    /// constraint requires this to be present exactly when `proxy_detected`.
    pub proxy_confidence: Option<String>,
    /// What was seen.
    pub proxy_observed_value: Option<String>,
    /// Which bundled list version produced an advisory match.
    pub cdn_list_version: Option<String>,
    /// When to look again.
    pub next_check_at: DateTime<Utc>,
}

/// Record what a verification sweep found.
///
/// Never writes `state = 'active'`: `tracking_domain_active_needs_cert` requires
/// an issued certificate, and DNS verification is not certificate issuance.
pub async fn record_verification(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackingDomainId,
    outcome: &VerificationOutcome,
) -> Result<Option<TrackingDomainRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainRow>(concat!(
        "update tracking_domain set \
           state = $3, \
           state_reason = $4, \
           dns_verified_at = $5, \
           last_verify_attempt_at = $6, \
           verification_failure_reason = $7, \
           proxy_detected = $8, \
           proxy_confidence = $9, \
           proxy_observed_value = $10, \
           cdn_list_version = $11, \
           next_check_at = $12, \
           updated_at = $6 \
         where workspace_id = $1 and id = $2 and deleted_at is null \
         returning ",
        tracking_domain_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(&outcome.state)
    .bind(outcome.state_reason.as_deref())
    .bind(outcome.dns_verified_at)
    .bind(outcome.last_verify_attempt_at)
    .bind(outcome.verification_failure_reason.as_deref())
    .bind(outcome.proxy_detected)
    .bind(outcome.proxy_confidence.as_deref())
    .bind(outcome.proxy_observed_value.as_deref())
    .bind(outcome.cdn_list_version.as_deref())
    .bind(outcome.next_check_at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One tracking domain that is due for a re-check, with its tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct DueRow {
    /// Which tenant to re-scope to before touching it.
    pub workspace_id: WorkspaceId,
    /// The row.
    pub id: TrackingDomainId,
}

/// Tracking domains whose next check is due.
///
/// `state = 'failed'` is excluded to match `tracking_domain_due_idx`, so this is
/// an index-only range scan rather than a table sweep.
// outhey:cross-tenant-ok the re-check sweep is instance-wide by definition; it
// runs under `WorkspaceScope::system()` and returns only ids plus the workspace
// to re-scope to, never tenant content.
pub async fn due_for_check(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<DueRow>, DbError> {
    sqlx::query_as::<_, DueRow>(
        "select workspace_id, id from tracking_domain \
          where deleted_at is null and state <> 'failed' and next_check_at <= $1 \
          order by next_check_at \
          limit $2",
    )
    .bind(now)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── tracking_domain_check ───────────────────────────────────────────────────

/// One row of `tracking_domain_check`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TrackingDomainCheckRow {
    /// Primary key.
    pub id: TrackingDomainCheckId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// Which host was checked.
    pub tracking_domain_id: TrackingDomainId,
    /// `cname` | `well_known` | `certificate`.
    pub kind: String,
    /// Whether it passed.
    pub ok: bool,
    /// What was actually seen, so the operator can compare it themselves.
    pub observed_value: Option<String>,
    /// How many resolvers were asked.
    pub resolver_count: i16,
    /// How many of them agreed with the expected target.
    pub resolver_agreement: i16,
    /// The HTTP status, for the fetch-shaped kinds.
    pub http_status: Option<i32>,
    /// How long it took.
    pub latency_ms: Option<i32>,
    /// The `dns_finding_code` this observation raised, when it raised one.
    pub finding_code: Option<String>,
    /// The transport error, when the check could not be made at all.
    pub error: Option<String>,
    /// When it ran.
    pub checked_at: DateTime<Utc>,
}

/// The column list every `tracking_domain_check` read selects.
macro_rules! check_columns {
    () => {
        "id, workspace_id, tracking_domain_id, kind, ok, observed_value, resolver_count, \
         resolver_agreement, http_status, latency_ms, finding_code, error, checked_at"
    };
}

/// What [`insert_check`] needs.
#[derive(Debug, Clone)]
pub struct NewTrackingDomainCheck {
    /// The id, minted by the caller.
    pub id: TrackingDomainCheckId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// Which host was checked.
    pub tracking_domain_id: TrackingDomainId,
    /// `cname` | `well_known` | `certificate`.
    pub kind: String,
    /// Whether it passed.
    pub ok: bool,
    /// What was seen.
    pub observed_value: Option<String>,
    /// How many resolvers answered.
    pub resolver_count: i16,
    /// How many agreed.
    pub resolver_agreement: i16,
    /// The HTTP status, for the fetch-shaped kinds.
    pub http_status: Option<i32>,
    /// How long it took.
    pub latency_ms: Option<i32>,
    /// The finding code raised, if any. Must exist in `dns_finding_code`.
    pub finding_code: Option<String>,
    /// The transport error.
    pub error: Option<String>,
    /// When it ran. Taken from the clock, never `now()`.
    pub checked_at: DateTime<Utc>,
}

/// Record one observation.
pub async fn insert_check(
    conn: &mut PgConnection,
    new: &NewTrackingDomainCheck,
) -> Result<TrackingDomainCheckRow, DbError> {
    sqlx::query_as::<_, TrackingDomainCheckRow>(concat!(
        "insert into tracking_domain_check \
           (id, workspace_id, tracking_domain_id, kind, ok, observed_value, resolver_count, \
            resolver_agreement, http_status, latency_ms, finding_code, error, checked_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
         returning ",
        check_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.tracking_domain_id.as_uuid())
    .bind(&new.kind)
    .bind(new.ok)
    .bind(new.observed_value.as_deref())
    .bind(new.resolver_count)
    .bind(new.resolver_agreement)
    .bind(new.http_status)
    .bind(new.latency_ms)
    .bind(new.finding_code.as_deref())
    .bind(new.error.as_deref())
    .bind(new.checked_at)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Filters for [`list_checks`].
#[derive(Debug, Clone, Default)]
pub struct CheckFilter {
    /// Restrict to one kind of observation.
    pub kind: Option<String>,
    /// Keyset anchor: rows strictly older than this id.
    pub before_id: Option<TrackingDomainCheckId>,
    /// How many rows to fetch.
    pub limit: i64,
}

/// The check history for one tracking domain, newest first.
///
/// Keyset on the UUIDv7 primary key, which orders by creation and never
/// repeats a row when a check lands mid-pagination.
pub async fn list_checks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    tracking_domain: TrackingDomainId,
    filter: &CheckFilter,
) -> Result<Vec<TrackingDomainCheckRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainCheckRow>(concat!(
        "select ",
        check_columns!(),
        " from tracking_domain_check \
          where workspace_id = $1 \
            and tracking_domain_id = $2 \
            and ($3::text is null or kind = $3) \
            and ($4::uuid is null or id < $4) \
          order by id desc \
          limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(tracking_domain.as_uuid())
    .bind(filter.kind.as_deref())
    .bind(filter.before_id.map(|id| id.as_uuid()))
    .bind(filter.limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The most recent observation of one kind.
pub async fn latest_check(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    tracking_domain: TrackingDomainId,
    kind: &str,
) -> Result<Option<TrackingDomainCheckRow>, DbError> {
    sqlx::query_as::<_, TrackingDomainCheckRow>(concat!(
        "select ",
        check_columns!(),
        " from tracking_domain_check \
          where workspace_id = $1 and tracking_domain_id = $2 and kind = $3 \
          order by checked_at desc \
          limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(tracking_domain.as_uuid())
    .bind(kind)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}
