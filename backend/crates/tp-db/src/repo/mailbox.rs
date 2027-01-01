//! Queries and row structs for the `mailbox` aggregate.
//!
//! Covers `mailbox`, `mailbox_alias`, `mailbox_credential`, `mailbox_probe`
//! and `mailbox_probe_stage`, `mailbox_status_transition`, `mailbox_folder`,
//! `mailbox_health_signal`, `mailbox_rotation_weight`/`_rung`,
//! `mailbox_readiness_state`, `mailbox_allowance` and `mailbox_vitals`.
//!
//! # Three rules this module enforces structurally
//!
//! 1. **A secret is never selected by a read.** `mailbox_credential` has one
//!    reader, [`active_credential`], and every other query in this file names
//!    its columns explicitly so a `select *` can never start returning
//!    ciphertext to a list endpoint.
//! 2. **A rejected replacement leaves the previous credential active.**
//!    [`reject_credential`] marks the *new* row `rejected` and touches nothing
//!    else, so the partial unique index keeps exactly one `active` row per
//!    purpose and the mailbox stays on the credential that works
//!    (design-api §4.6.3).
//! 3. **The IDLE lease is a row, not a held connection.** [`claim_idle_lease`]
//!    is a conditional `UPDATE` — one round trip, no transaction held open —
//!    because a supervisor that keeps a database connection per watched mailbox
//!    exhausts the pool at twenty mailboxes.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    DomainId, JobId, MailboxAliasId, MailboxId, ProviderTenantId, TrackingDomainId, UserId,
    WorkspaceId,
};

use crate::error::DbError;
use crate::repo::domain::SealedSecret;
use crate::sub_id;

sub_id!(
    /// One credential row: a password, an app password or an OAuth token.
    MailboxCredentialId
);
sub_id!(
    /// One connection test, with its eight stages.
    MailboxProbeId
);
sub_id!(
    /// One stage of one connection test.
    MailboxProbeStageId
);
sub_id!(
    /// One IMAP folder with its incremental-fetch cursor.
    MailboxFolderId
);
sub_id!(
    /// One computed value of one named health signal.
    HealthSignalId
);
sub_id!(
    /// One computation of the rotation multiplier ladder.
    RotationWeightId
);
sub_id!(
    /// One rung of one ladder computation.
    RotationRungId
);
sub_id!(
    /// One gate's outcome for one mailbox.
    ReadinessStateId
);
sub_id!(
    /// One point-in-time vitals snapshot.
    VitalsId
);
sub_id!(
    /// One recorded state transition.
    StatusTransitionId
);

// ── enums ───────────────────────────────────────────────────────────────────

/// `mailbox_status`, the native enum `0083_provider_tenants_mailboxes.sql` fixes.
///
/// Orthogonal facts — `enabled_for_campaigns`, `retired_at`, `cooling_until` —
/// are **not** statuses. A retired mailbox that still receives is `active` with
/// `retired_at` set, because collapsing them into one column is how "why is
/// this not sending" becomes unanswerable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize)]
#[sqlx(type_name = "mailbox_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum MailboxStatus {
    /// Created, not yet probed.
    SetupPending,
    /// Usable.
    Active,
    /// An operator paused it.
    Paused,
    /// The OAuth grant died.
    NeedsReauth,
    /// IMAP or SMTP will not authenticate or will not connect.
    ConnectionError,
    /// The sending domain fails a hard DNS gate.
    DnsError,
    /// The provider revoked us, or the tenant went away.
    Disconnected,
}

impl MailboxStatus {
    /// Every status, for filter validation.
    pub const ALL: &'static [Self] = &[
        Self::SetupPending,
        Self::Active,
        Self::Paused,
        Self::NeedsReauth,
        Self::ConnectionError,
        Self::DnsError,
        Self::Disconnected,
    ];

    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SetupPending => "setup_pending",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::NeedsReauth => "needs_reauth",
            Self::ConnectionError => "connection_error",
            Self::DnsError => "dns_error",
            Self::Disconnected => "disconnected",
        }
    }

    /// Parse the wire spelling. `None` is a `400`, never a silently empty list.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == value)
    }

    /// Can a campaign send from a mailbox in this status?
    ///
    /// Status alone is not sufficient — `enabled_for_campaigns`, `retired_at`,
    /// the readiness gates and the rotation weight all still apply. This is the
    /// status half of the predicate that `mailbox_sendable_idx` indexes.
    #[must_use]
    pub const fn permits_sending(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// `mailbox_warmup_state`, the second native enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize)]
#[sqlx(type_name = "mailbox_warmup_state", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum WarmupState {
    /// Warmup is off.
    Disabled,
    /// Warmup is on but suspended.
    Paused,
    /// Climbing the ramp.
    Ramping,
    /// At the configured ceiling.
    Active,
    /// Running, but a signal says it is not working.
    Degraded,
}

impl WarmupState {
    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Paused => "paused",
            Self::Ramping => "ramping",
            Self::Active => "active",
            Self::Degraded => "degraded",
        }
    }
}

/// What kind of secret a credential row holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPurpose {
    /// IMAP password.
    ImapPassword,
    /// SMTP password.
    SmtpPassword,
    /// Relay password, for the split relay+IMAP provider.
    RelayPassword,
    /// A provider-issued app password.
    AppPassword,
    /// Short-lived OAuth access token.
    OauthAccessToken,
    /// Long-lived OAuth refresh token.
    OauthRefreshToken,
    /// A Microsoft Graph delegated token.
    GraphDelegatedToken,
}

impl CredentialPurpose {
    /// The database spelling, matching the column's check constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImapPassword => "imap_password",
            Self::SmtpPassword => "smtp_password",
            Self::RelayPassword => "relay_password",
            Self::AppPassword => "app_password",
            Self::OauthAccessToken => "oauth_access_token",
            Self::OauthRefreshToken => "oauth_refresh_token",
            Self::GraphDelegatedToken => "graph_delegated_token",
        }
    }
}

// ── mailbox ─────────────────────────────────────────────────────────────────

/// One row of `mailbox`. **No secret column appears here.**
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MailboxRow {
    /// Primary key.
    pub id: MailboxId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The sending domain, when it is one we manage.
    pub domain_id: Option<DomainId>,
    /// The provider tenant, for OAuth mailboxes.
    pub provider_tenant_id: Option<ProviderTenantId>,
    /// The tracking host used for opens, clicks and One-Click unsubscribe.
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// The address, as the operator typed it.
    pub email: String,
    /// How it connects.
    pub provider: String,
    /// The state machine.
    pub status: MailboxStatus,
    /// The machine reason behind a non-`active` status.
    pub status_reason: Option<String>,
    /// The provider's verbatim message, plus structured context.
    pub status_detail: serde_json::Value,
    /// When the status last changed.
    pub status_changed_at: DateTime<Utc>,
    /// Soft exclusion from rotation, orthogonal to `status`.
    pub enabled_for_campaigns: bool,
    /// Retired: stops sending, keeps receiving, keeps history.
    pub retired_at: Option<DateTime<Utc>>,
    /// Why it was retired.
    pub retired_reason: Option<String>,
    /// A protection rule put it on ice until this instant.
    pub cooling_until: Option<DateTime<Utc>>,
    /// Which rule, and why.
    pub cooling_reason: Option<String>,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// Reply-To, when it differs from the address.
    pub reply_to: Option<String>,
    /// Sanitised signature HTML.
    pub signature_html: Option<String>,
    /// Campaign ceiling. Warmup is reserved off the top and never counts here.
    pub daily_campaign_limit: i32,
    /// Minimum spacing between two campaign sends from this mailbox.
    pub min_gap_across_campaigns_minutes: i32,
    /// The zone the sending day is computed in.
    pub send_window_timezone: String,
    /// Warmup's own state machine.
    pub warmup_state: WarmupState,
    /// Free-form grouping labels.
    pub tags: Vec<String>,
    /// IMAP host.
    pub imap_host: Option<String>,
    /// IMAP port.
    pub imap_port: Option<i32>,
    /// `tls` | `starttls` | `none`.
    pub imap_security: Option<String>,
    /// IMAP username, which is often but not always the address.
    pub imap_username: Option<String>,
    /// SMTP host.
    pub smtp_host: Option<String>,
    /// SMTP port.
    pub smtp_port: Option<i32>,
    /// `tls` | `starttls` | `none`.
    pub smtp_security: Option<String>,
    /// SMTP username.
    pub smtp_username: Option<String>,
    /// Which relay, for the split provider.
    pub relay_provider: Option<String>,
    /// Whether the operator opted into plaintext transport.
    pub allow_insecure_transport: bool,
    /// How the hosts were found: operator, MX table, SRV, autoconfig, probe.
    pub discovery_method: Option<String>,
    /// Observed IMAP capabilities.
    pub imap_capabilities: Vec<String>,
    /// Whether IDLE is advertised. `None` until probed.
    pub imap_idle_supported: Option<bool>,
    /// Whether CONDSTORE is advertised.
    pub imap_condstore_supported: Option<bool>,
    /// Whether MOVE is advertised.
    pub imap_move_supported: Option<bool>,
    /// Observed ESMTP keywords.
    pub smtp_esmtp: Vec<String>,
    /// The provider's message-size ceiling.
    pub smtp_max_message_bytes: Option<i32>,
    /// Whether a variable envelope return path survives. False on OAuth-sent
    /// Gmail and Microsoft mail, which decides how well threading will work.
    pub supports_verp: Option<bool>,
    /// The ESP behind the MX.
    pub esp: Option<String>,
    /// The MX host we resolved.
    pub mx_host: Option<String>,
    /// The per-mailbox circuit breaker, on the row so it survives a restart.
    pub circuit_state: String,
    /// Consecutive failures against the breaker.
    pub circuit_failure_count: i32,
    /// When the breaker may try again.
    pub circuit_reopen_at: Option<DateTime<Utc>>,
    /// Granted OAuth scopes.
    pub oauth_scopes: Vec<String>,
    /// When the access token dies.
    pub oauth_expires_at: Option<DateTime<Utc>>,
    /// When it first connected.
    pub connected_at: Option<DateTime<Utc>>,
    /// The last successful anything.
    pub last_success_at: Option<DateTime<Utc>>,
    /// The last failure, structured.
    pub last_error: Option<serde_json::Value>,
    /// When it was last probed.
    pub last_probe_at: Option<DateTime<Utc>>,
    /// When the probe scheduler should look again.
    pub next_probe_at: Option<DateTime<Utc>>,
    /// The first outbound of any class. Ramp day 1 starts here.
    pub first_send_at: Option<DateTime<Utc>>,
    /// The local day the ramp started.
    pub ramp_started_on: Option<NaiveDate>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last mutation.
    pub updated_at: DateTime<Utc>,
}

impl MailboxRow {
    /// The `From:` display name, when the operator set one.
    #[must_use]
    pub fn sender_name(&self) -> Option<String> {
        match (
            self.sender_first_name.as_deref(),
            self.sender_last_name.as_deref(),
        ) {
            (None, None) => None,
            (Some(first), None) => Some(first.to_owned()),
            (None, Some(last)) => Some(last.to_owned()),
            (Some(first), Some(last)) => Some(format!("{first} {last}")),
        }
    }

    /// Every structural reason this mailbox may not send a campaign right now.
    ///
    /// Returns the reasons rather than a boolean, because "why is this mailbox
    /// not sending" must be answerable in one click (research-deliverability
    /// §3.7) and a `false` answers nothing. Readiness gates and rotation weight
    /// are evaluated elsewhere and add to this list.
    #[must_use]
    pub fn sending_blockers(&self, now: DateTime<Utc>) -> Vec<&'static str> {
        let mut blockers = Vec::new();
        if !self.status.permits_sending() {
            blockers.push(match self.status {
                MailboxStatus::SetupPending => "setup_pending",
                MailboxStatus::Paused => "operator_paused",
                MailboxStatus::NeedsReauth => "needs_reauth",
                MailboxStatus::ConnectionError => "connection_error",
                MailboxStatus::DnsError => "dns_error",
                MailboxStatus::Disconnected => "disconnected",
                MailboxStatus::Active => "active",
            });
        }
        if !self.enabled_for_campaigns {
            blockers.push("disabled_for_campaigns");
        }
        if self.retired_at.is_some() {
            blockers.push("retired");
        }
        if self.cooling_until.is_some_and(|until| until > now) {
            blockers.push("cooling");
        }
        if self.circuit_state == "open" {
            blockers.push("circuit_open");
        }
        if self.daily_campaign_limit <= 0 {
            blockers.push("daily_limit_zero");
        }
        blockers
    }
}

/// The column list every `mailbox` read selects. Deliberately explicit: a
/// `select *` here would eventually return a column somebody added that must
/// not leave the process.
macro_rules! mailbox_columns {
    () => {
        "id, workspace_id, domain_id, provider_tenant_id, tracking_domain_id, email, \
         provider, status, status_reason, status_detail, status_changed_at, \
         enabled_for_campaigns, retired_at, retired_reason, cooling_until, cooling_reason, \
         sender_first_name, sender_last_name, reply_to, signature_html, \
         daily_campaign_limit, min_gap_across_campaigns_minutes, send_window_timezone, \
         warmup_state, tags, imap_host, imap_port, imap_security, imap_username, \
         smtp_host, smtp_port, smtp_security, smtp_username, relay_provider, \
         allow_insecure_transport, discovery_method, imap_capabilities, \
         imap_idle_supported, imap_condstore_supported, imap_move_supported, \
         smtp_esmtp, smtp_max_message_bytes, supports_verp, esp, mx_host, \
         circuit_state, circuit_failure_count, circuit_reopen_at, oauth_scopes, \
         oauth_expires_at, connected_at, last_success_at, last_error, last_probe_at, \
         next_probe_at, first_send_at, ramp_started_on, created_at, updated_at"
    };
}

/// The connection facts a mailbox is created with.
#[derive(Debug, Clone, Default)]
pub struct ConnectionFacts {
    /// IMAP host.
    pub imap_host: Option<String>,
    /// IMAP port.
    pub imap_port: Option<i32>,
    /// `tls` | `starttls` | `none`.
    pub imap_security: Option<String>,
    /// IMAP username.
    pub imap_username: Option<String>,
    /// SMTP host.
    pub smtp_host: Option<String>,
    /// SMTP port.
    pub smtp_port: Option<i32>,
    /// `tls` | `starttls` | `none`.
    pub smtp_security: Option<String>,
    /// SMTP username.
    pub smtp_username: Option<String>,
    /// Which relay, for the split provider.
    pub relay_provider: Option<String>,
    /// Relay host.
    pub relay_host: Option<String>,
    /// Relay port.
    pub relay_port: Option<i32>,
    /// Relay transport security.
    pub relay_security: Option<String>,
    /// Relay username.
    pub relay_username: Option<String>,
    /// Whether the operator opted into plaintext.
    pub allow_insecure_transport: bool,
    /// How the hosts were found.
    pub discovery_method: Option<String>,
}

/// What [`insert`] writes.
#[derive(Debug, Clone)]
pub struct NewMailbox {
    /// The id.
    pub id: MailboxId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The sending domain, when it is one we manage.
    pub domain_id: Option<DomainId>,
    /// The provider tenant, for OAuth.
    pub provider_tenant_id: Option<ProviderTenantId>,
    /// The address.
    pub email: String,
    /// How it connects.
    pub provider: String,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// Campaign ceiling.
    pub daily_campaign_limit: i32,
    /// Labels.
    pub tags: Vec<String>,
    /// The hosts and ports.
    pub connection: ConnectionFacts,
    /// Who connected it.
    pub created_by: Option<UserId>,
}

/// Connect a mailbox.
///
/// Always lands in `setup_pending`: the schema's `mailbox_imap_required` and
/// `mailbox_smtp_or_relay` constraints only relax for that status, which is
/// what makes "probe before active" structural rather than remembered.
pub async fn insert(conn: &mut PgConnection, new: &NewMailbox) -> Result<MailboxRow, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "insert into mailbox \
           (id, workspace_id, domain_id, provider_tenant_id, email, provider, \
            sender_first_name, sender_last_name, daily_campaign_limit, tags, \
            imap_host, imap_port, imap_security, imap_username, \
            smtp_host, smtp_port, smtp_security, smtp_username, \
            relay_provider, relay_host, relay_port, relay_security, relay_username, \
            allow_insecure_transport, discovery_method, created_by) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18, \
                 $19,$20,$21,$22,$23,$24,$25,$26) \
         returning ",
        mailbox_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.domain_id.map(|id| id.as_uuid()))
    .bind(new.provider_tenant_id.map(|id| id.as_uuid()))
    .bind(&new.email)
    .bind(&new.provider)
    .bind(new.sender_first_name.as_deref())
    .bind(new.sender_last_name.as_deref())
    .bind(new.daily_campaign_limit)
    .bind(&new.tags)
    .bind(new.connection.imap_host.as_deref())
    .bind(new.connection.imap_port)
    .bind(new.connection.imap_security.as_deref())
    .bind(new.connection.imap_username.as_deref())
    .bind(new.connection.smtp_host.as_deref())
    .bind(new.connection.smtp_port)
    .bind(new.connection.smtp_security.as_deref())
    .bind(new.connection.smtp_username.as_deref())
    .bind(new.connection.relay_provider.as_deref())
    .bind(new.connection.relay_host.as_deref())
    .bind(new.connection.relay_port)
    .bind(new.connection.relay_security.as_deref())
    .bind(new.connection.relay_username.as_deref())
    .bind(new.connection.allow_insecure_transport)
    .bind(new.connection.discovery_method.as_deref())
    .bind(new.created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One mailbox by id.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
) -> Result<Option<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Lock the row for the rest of the caller's status transition transaction.
pub async fn find_for_update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
) -> Result<Option<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox where workspace_id = $1 and id = $2 and deleted_at is null for update"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One mailbox by address, case-insensitively.
pub async fn find_by_email(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    email: &str,
) -> Result<Option<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox \
          where workspace_id = $1 and email_normalised = lower($2) and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(email)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Filters for the estate table.
#[derive(Debug, Clone, Default)]
pub struct MailboxFilter {
    /// Any of these statuses.
    pub statuses: Vec<MailboxStatus>,
    /// Any of these providers.
    pub providers: Vec<String>,
    /// Only mailboxes on this domain.
    pub domain_id: Option<DomainId>,
    /// Only mailboxes in this provider tenant.
    pub provider_tenant_id: Option<ProviderTenantId>,
    /// Every one of these tags (AND, not OR).
    pub tags: Vec<String>,
    /// Restrict by warmup state.
    pub warmup_state: Option<WarmupState>,
    /// Only mailboxes with, or without, a recorded error.
    pub has_error: Option<bool>,
    /// Free text over address and sender name.
    pub query: Option<String>,
    /// Page size.
    pub limit: i64,
    /// Keyset cursor: return rows after this id.
    pub after: Option<MailboxId>,
}

/// The estate, ordered by id so keyset pagination is chronological.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &MailboxFilter,
) -> Result<Vec<MailboxRow>, DbError> {
    let statuses: Vec<String> = filter
        .statuses
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox \
          where workspace_id = $1 and deleted_at is null \
            and (cardinality($2::text[]) = 0 or status::text = any($2)) \
            and (cardinality($3::text[]) = 0 or provider = any($3)) \
            and ($4::uuid is null or domain_id = $4) \
            and ($5::uuid is null or provider_tenant_id = $5) \
            and (cardinality($6::text[]) = 0 or tags @> $6) \
            and ($7::text is null or warmup_state::text = $7) \
            and ($8::bool is null or (last_error is not null) = $8) \
            and ($9::text is null \
                 or email_normalised like '%' || lower($9) || '%' \
                 or coalesce(sender_first_name, '') ilike '%' || $9 || '%' \
                 or coalesce(sender_last_name, '') ilike '%' || $9 || '%' \
                 or tags @> array[lower($9)]) \
            and ($10::uuid is null or id > $10) \
          order by id \
          limit $11"
    ))
    .bind(workspace.as_uuid())
    .bind(&statuses)
    .bind(&filter.providers)
    .bind(filter.domain_id.map(|id| id.as_uuid()))
    .bind(filter.provider_tenant_id.map(|id| id.as_uuid()))
    .bind(&filter.tags)
    .bind(filter.warmup_state.map(WarmupState::as_str))
    .bind(filter.has_error)
    .bind(filter.query.as_deref())
    .bind(filter.after.map(|id| id.as_uuid()))
    .bind(filter.limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Every mailbox a bulk action named, filtered to this workspace.
///
/// The estate's `select all matching the filter` path hands ids here rather
/// than re-running the filter, so what the operator saw and what is mutated
/// cannot drift between the two queries.
pub async fn find_many(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[MailboxId],
) -> Result<Vec<MailboxRow>, DbError> {
    let uuids: Vec<uuid::Uuid> = ids.iter().map(MailboxId::as_uuid).collect();
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox where workspace_id = $1 and id = any($2) and deleted_at is null \
          order by id"
    ))
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A partial update of the operator-editable fields.
///
/// **Every field is `Option<Option<T>>`.** The outer `None` means "not
/// mentioned, leave unchanged"; `Some(None)` means "explicitly cleared". That
/// distinction is the whole of design-api §4.6.4's `blank_means:
/// leave_unchanged` rule: the parity target resets blanks to defaults on bulk
/// edit and silently wipes signatures across a whole estate.
#[derive(Debug, Clone, Default)]
#[allow(
    clippy::option_option,
    reason = "the three states are exactly what this type is for: absent = leave \
              unchanged, Some(None) = clear, Some(Some(v)) = set. Collapsing to \
              Option<T> reproduces the parity target's silent signature-wipe on bulk \
              edit, which is the bug this struct exists to prevent"
)]
pub struct MailboxPatch {
    /// From-name, first half.
    pub sender_first_name: Option<Option<String>>,
    /// From-name, second half.
    pub sender_last_name: Option<Option<String>>,
    /// Reply-To.
    pub reply_to: Option<Option<String>>,
    /// Sanitised signature HTML.
    pub signature_html: Option<Option<String>>,
    /// Campaign ceiling.
    pub daily_campaign_limit: Option<i32>,
    /// Minimum spacing between campaign sends.
    pub min_gap_across_campaigns_minutes: Option<i32>,
    /// The tracking host.
    pub tracking_domain_id: Option<Option<TrackingDomainId>>,
    /// Labels, replaced wholesale when present.
    pub tags: Option<Vec<String>>,
    /// Soft exclusion from rotation.
    pub enabled_for_campaigns: Option<bool>,
    /// The zone the sending day is computed in.
    pub send_window_timezone: Option<String>,
}

impl MailboxPatch {
    /// Does this patch ask for any change at all?
    ///
    /// A bulk edit whose changes object is empty must be a no-op, not a write
    /// that bumps `updated_at` on two hundred rows.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sender_first_name.is_none()
            && self.sender_last_name.is_none()
            && self.reply_to.is_none()
            && self.signature_html.is_none()
            && self.daily_campaign_limit.is_none()
            && self.min_gap_across_campaigns_minutes.is_none()
            && self.tracking_domain_id.is_none()
            && self.tags.is_none()
            && self.enabled_for_campaigns.is_none()
            && self.send_window_timezone.is_none()
    }
}

/// Apply a patch to one mailbox.
///
/// The `coalesce($n, column)` shape carries "leave unchanged" into SQL, and the
/// paired `$n_set` boolean carries "explicitly cleared" — `coalesce` alone
/// cannot express a deliberate `null`.
pub async fn patch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    patch: &MailboxPatch,
) -> Result<Option<MailboxRow>, DbError> {
    if patch.is_empty() {
        return find(conn, workspace, id).await;
    }
    sqlx::query_as::<_, MailboxRow>(concat!(
        "update mailbox set \
            sender_first_name = case when $3 then $4 else sender_first_name end, \
            sender_last_name  = case when $5 then $6 else sender_last_name end, \
            reply_to          = case when $7 then $8 else reply_to end, \
            signature_html    = case when $9 then $10 else signature_html end, \
            daily_campaign_limit = coalesce($11, daily_campaign_limit), \
            min_gap_across_campaigns_minutes = \
                coalesce($12, min_gap_across_campaigns_minutes), \
            tracking_domain_id = case when $13 then $14 else tracking_domain_id end, \
            tags = coalesce($15, tags), \
            enabled_for_campaigns = coalesce($16, enabled_for_campaigns), \
            send_window_timezone = coalesce($17, send_window_timezone), \
            updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null \
         returning ",
        mailbox_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(patch.sender_first_name.is_some())
    .bind(patch.sender_first_name.clone().flatten())
    .bind(patch.sender_last_name.is_some())
    .bind(patch.sender_last_name.clone().flatten())
    .bind(patch.reply_to.is_some())
    .bind(patch.reply_to.clone().flatten())
    .bind(patch.signature_html.is_some())
    .bind(patch.signature_html.clone().flatten())
    .bind(patch.daily_campaign_limit)
    .bind(patch.min_gap_across_campaigns_minutes)
    .bind(patch.tracking_domain_id.is_some())
    .bind(patch.tracking_domain_id.flatten().map(|id| id.as_uuid()))
    .bind(patch.tags.as_ref())
    .bind(patch.enabled_for_campaigns)
    .bind(patch.send_window_timezone.as_deref())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Move a mailbox to a new status, recording the reason.
///
/// The transition row is written by [`record_transition`] in the same
/// transaction; this function does not write it, because the caller knows the
/// actor and the evidence and this one does not.
pub async fn set_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    status: MailboxStatus,
    reason: Option<&str>,
    detail: &serde_json::Value,
    at: DateTime<Utc>,
) -> Result<Option<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "update mailbox set status = $3::mailbox_status, status_reason = $4, \
                connected_at = case when $3::mailbox_status = 'active' and status <> 'paused' \
                                    then coalesce(connected_at, $6) else connected_at end, \
                status_detail = $5, status_changed_at = $6, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null \
         returning ",
        mailbox_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(status.as_str())
    .bind(reason)
    .bind(detail)
    .bind(at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Record everything a successful probe learned.
#[derive(Debug, Clone, Default)]
pub struct ObservedCapabilities {
    /// IMAP capability strings.
    pub imap_capabilities: Vec<String>,
    /// Whether IDLE is advertised.
    pub imap_idle_supported: Option<bool>,
    /// Whether CONDSTORE is advertised.
    pub imap_condstore_supported: Option<bool>,
    /// Whether MOVE is advertised.
    pub imap_move_supported: Option<bool>,
    /// ESMTP keywords.
    pub smtp_esmtp: Vec<String>,
    /// The provider's message-size ceiling.
    pub smtp_max_message_bytes: Option<i32>,
    /// Whether VERP survives.
    pub supports_verp: Option<bool>,
    /// The ESP behind the MX.
    pub esp: Option<String>,
    /// The MX host.
    pub mx_host: Option<String>,
}

/// Store the capabilities a probe observed.
///
/// Drives IDLE-versus-poll, the CONDSTORE incremental path and which reply
/// matching rungs are available for this mailbox.
pub async fn record_capabilities(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    observed: &ObservedCapabilities,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox set imap_capabilities = $3, imap_idle_supported = $4, \
                imap_condstore_supported = $5, imap_move_supported = $6, \
                smtp_esmtp = $7, smtp_max_message_bytes = $8, supports_verp = $9, \
                esp = coalesce($10, esp), mx_host = coalesce($11, mx_host), \
                last_probe_at = $12, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(&observed.imap_capabilities)
    .bind(observed.imap_idle_supported)
    .bind(observed.imap_condstore_supported)
    .bind(observed.imap_move_supported)
    .bind(&observed.smtp_esmtp)
    .bind(observed.smtp_max_message_bytes)
    .bind(observed.supports_verp)
    .bind(observed.esp.as_deref())
    .bind(observed.mx_host.as_deref())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Schedule the next reachability probe.
pub async fn schedule_probe(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    next_probe_at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox set next_probe_at = $3, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(next_probe_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mailboxes whose probe is due.
// outhey:cross-tenant-ok the probe scheduler sweeps every workspace under a system
// scope and re-scopes per row before doing any work.
pub async fn due_for_probe(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox \
          where deleted_at is null and next_probe_at is not null and next_probe_at <= $1 \
          order by next_probe_at limit $2"
    ))
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Mailboxes whose OAuth token expires inside `within`.
///
/// The reconnection sweep of design-ux-flows §2.4.6: refresh before death, and
/// classify a failure as `refresh_token_revoked` versus transient rather than
/// waking the operator for every network blip.
// outhey:cross-tenant-ok the refresh sweep is instance-wide; the caller re-scopes to
// each row's workspace before writing a credential.
pub async fn oauth_expiring_within(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    within: chrono::Duration,
    limit: i64,
) -> Result<Vec<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "select ",
        mailbox_columns!(),
        " from mailbox \
          where deleted_at is null and oauth_expires_at is not null \
            and oauth_expires_at <= $1 \
          order by oauth_expires_at limit $2"
    ))
    .bind(now + within)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Retire a mailbox: stop sending, keep receiving, keep everything.
///
/// The end state design-ux-flows §2.4.9 requires. Deleting a mailbox that has
/// sent mail is refused at the service layer; this is what is offered instead.
pub async fn retire(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    reason: &str,
    at: DateTime<Utc>,
) -> Result<Option<MailboxRow>, DbError> {
    sqlx::query_as::<_, MailboxRow>(concat!(
        "update mailbox set retired_at = $4, retired_reason = $3, \
                enabled_for_campaigns = false, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null \
         returning ",
        mailbox_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reason)
    .bind(at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a mailbox.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update mailbox set deleted_at = $3, enabled_for_campaigns = false, \
                next_probe_at = null, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Has this mailbox ever put a message on the wire?
///
/// The refusal behind "deleting a mailbox that has sent mail is refused; retire
/// is offered instead".
pub async fn has_sent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
) -> Result<bool, DbError> {
    let found: Option<(bool,)> = sqlx::query_as(
        "select first_send_at is not null from mailbox \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some_and(|(sent,)| sent))
}

// ── credentials ─────────────────────────────────────────────────────────────

/// Store a new credential, superseding any live one for the same purpose.
///
/// Two statements in one transaction: supersede, then insert. The partial
/// unique index `(mailbox_id, purpose) where status = 'active'` is what makes
/// this safe under concurrency — a second writer's insert fails rather than
/// producing two live passwords.
pub async fn store_credential(
    conn: &mut PgConnection,
    id: MailboxCredentialId,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    purpose: CredentialPurpose,
    secret: &SealedSecret,
    expires_at: Option<DateTime<Utc>>,
    created_by: Option<UserId>,
) -> Result<MailboxCredentialId, DbError> {
    sqlx::query(
        "update mailbox_credential set status = 'superseded' \
          where workspace_id = $1 and mailbox_id = $2 and purpose = $3 and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(purpose.as_str())
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into mailbox_credential \
           (id, workspace_id, mailbox_id, purpose, secret_ciphertext, secret_nonce, \
            secret_key_id, secret_alg, expires_at, created_by) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(purpose.as_str())
    .bind(&secret.ciphertext)
    .bind(&secret.nonce)
    .bind(&secret.key_id)
    .bind(&secret.alg)
    .bind(expires_at)
    .bind(created_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

/// The live secret for one purpose.
///
/// **The only reader of `secret_ciphertext` in the codebase.** Everything else
/// names its columns, so no list endpoint can start returning ciphertext by
/// accident.
pub async fn active_credential(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    purpose: CredentialPurpose,
) -> Result<Option<(MailboxCredentialId, SealedSecret)>, DbError> {
    let row: Option<(MailboxCredentialId, Vec<u8>, Vec<u8>, String, String)> = sqlx::query_as(
        "select id, secret_ciphertext, secret_nonce, secret_key_id, secret_alg \
           from mailbox_credential \
          where workspace_id = $1 and mailbox_id = $2 and purpose = $3 and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(purpose.as_str())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(id, ciphertext, nonce, key_id, alg)| {
        (
            id,
            SealedSecret {
                ciphertext,
                nonce,
                key_id,
                alg,
            },
        )
    }))
}

/// Mark a replacement credential rejected and restore the one it superseded.
///
/// design-api §4.6.3: "the connection is left on the previous working
/// credential". Rejecting the new row and un-superseding the old one is that
/// sentence, and the order matters — the unique index permits exactly one
/// `active` row, so the reject must land first.
pub async fn reject_credential(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    purpose: CredentialPurpose,
    rejected: MailboxCredentialId,
    error: &serde_json::Value,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_credential set status = 'rejected', last_rejected_at = $4, \
                last_error = $5 \
          where workspace_id = $1 and id = $2 and mailbox_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(rejected.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(at)
    .bind(error)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "update mailbox_credential set status = 'active' \
          where id = ( \
            select id from mailbox_credential \
             where workspace_id = $1 and mailbox_id = $2 and purpose = $3 \
               and status = 'superseded' \
             order by created_at desc limit 1)",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(purpose.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

/// Record that a credential worked.
pub async fn mark_credential_verified(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxCredentialId,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_credential set last_verified_at = $3, last_error = null \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record the OAuth grant's shape on the mailbox row.
///
/// The scopes and the expiry are not secrets — they drive the reconnection
/// sweep and the "which scopes did we actually get" panel — so they live on the
/// mailbox and only the tokens go in `mailbox_credential`.
pub async fn record_oauth_grant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxId,
    scopes: &[String],
    expires_at: Option<DateTime<Utc>>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox set oauth_scopes = $3, oauth_expires_at = $4, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(scopes)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

// ── probes ──────────────────────────────────────────────────────────────────

/// The eight stages, in the order design-ux-flows §2.4.5 fixes.
///
/// Reported separately because "connection failed" is useless at two hundred
/// rows: a blocked outbound 587 shows up at [`ProbeStage::TcpConnect`] and
/// nowhere else, and that is a VPS problem rather than a credential problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStage {
    /// Does the host exist?
    DnsResolve,
    /// Is the port reachable? A blocked egress port surfaces only here.
    TcpConnect,
    /// Certificate, hostname, protocol floor.
    TlsHandshake,
    /// The server's verbatim response to `LOGIN`/`AUTHENTICATE`.
    ImapAuth,
    /// Capabilities and the Sent/Junk/Archive folders reply detection needs.
    ImapCapability,
    /// The server's verbatim response to `EHLO` + `AUTH`.
    SmtpAuth,
    /// A live delivery whose `Authentication-Results` we read back.
    PlacementProbe,
    /// Re-reading Sent, to confirm the provider files it where we expect.
    SentReread,
}

impl ProbeStage {
    /// The eight stages in order.
    pub const ALL: &'static [Self] = &[
        Self::DnsResolve,
        Self::TcpConnect,
        Self::TlsHandshake,
        Self::ImapAuth,
        Self::ImapCapability,
        Self::SmtpAuth,
        Self::PlacementProbe,
        Self::SentReread,
    ];

    /// The `stage_key` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsResolve => "dns_resolve",
            Self::TcpConnect => "tcp_connect",
            Self::TlsHandshake => "tls_handshake",
            Self::ImapAuth => "imap_auth",
            Self::ImapCapability => "imap_capability",
            Self::SmtpAuth => "smtp_auth",
            Self::PlacementProbe => "placement_probe",
            Self::SentReread => "sent_reread",
        }
    }

    /// The 1-based `stage_no` the unique index keys on.
    #[must_use]
    pub const fn number(self) -> i16 {
        match self {
            Self::DnsResolve => 1,
            Self::TcpConnect => 2,
            Self::TlsHandshake => 3,
            Self::ImapAuth => 4,
            Self::ImapCapability => 5,
            Self::SmtpAuth => 6,
            Self::PlacementProbe => 7,
            Self::SentReread => 8,
        }
    }

    /// What a failure at this stage actually means, in one operator-facing
    /// sentence. Rendered verbatim next to the server's own response.
    #[must_use]
    pub const fn failure_meaning(self) -> &'static str {
        match self {
            Self::DnsResolve => "The hostname does not resolve. Usually a typo.",
            Self::TcpConnect => {
                "The port is not reachable. A host that blocks outbound 587 or 465 \
                 shows up here and nowhere else."
            }
            Self::TlsHandshake => {
                "TLS failed: an expired certificate, a hostname mismatch, or a \
                 protocol floor the server will not meet."
            }
            Self::ImapAuth => "IMAP rejected the credentials. The server's own words are below.",
            Self::ImapCapability => {
                "The mailbox authenticated but its folders could not be listed, so \
                 reply detection and warmup rescue have nowhere to look."
            }
            Self::SmtpAuth => "SMTP rejected the credentials. The server's own words are below.",
            Self::PlacementProbe => {
                "The test message did not produce a usable authentication verdict."
            }
            Self::SentReread => {
                "The message was accepted but was not found in Sent, so this provider \
                 files sent mail somewhere we do not yet know about."
            }
        }
    }
}

/// One row of `mailbox_probe`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProbeRow {
    /// Primary key.
    pub id: MailboxProbeId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Why this probe ran.
    pub kind: String,
    /// `running` | `ok` | `partial` | `failed`.
    pub outcome: String,
    /// Which stage stopped it.
    pub failing_stage: Option<String>,
    /// Whether stage 7 actually sent.
    pub probe_send: bool,
    /// Whether stage 7's verdict came from a receiver that is not the sending
    /// tenant. A same-provider self-send cannot satisfy a hard gate.
    pub external_receiver: bool,
    /// The verbatim `Authentication-Results` header, when there was one.
    pub authentication_results: Option<String>,
    /// The `Received` chain, for the reverse-DNS gate's evidence.
    pub received_chain: Vec<String>,
    /// Non-fatal observations, e.g. "IDLE not advertised".
    pub warnings: Vec<String>,
    /// Start.
    pub started_at: DateTime<Utc>,
    /// End.
    pub finished_at: Option<DateTime<Utc>>,
}

/// One row of `mailbox_probe_stage`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProbeStageRow {
    /// Primary key.
    pub id: MailboxProbeStageId,
    /// The probe.
    pub probe_id: MailboxProbeId,
    /// 1–8.
    pub stage_no: i16,
    /// The stage key.
    pub stage_key: String,
    /// Whether it passed.
    pub ok: bool,
    /// How long it took.
    pub latency_ms: Option<i32>,
    /// The server's exact response line, credentials already redacted.
    pub server_response: Option<String>,
    /// A stable code for grouping failures by cause.
    pub error_code: Option<String>,
    /// Structured context.
    pub detail: serde_json::Value,
}

/// Open a probe.
pub async fn start_probe(
    conn: &mut PgConnection,
    id: MailboxProbeId,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    kind: &str,
    job: Option<JobId>,
    requested_by: Option<UserId>,
) -> Result<MailboxProbeId, DbError> {
    sqlx::query(
        "insert into mailbox_probe (id, workspace_id, mailbox_id, kind, job_id, requested_by) \
         values ($1,$2,$3,$4,$5,$6)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(kind)
    .bind(job.map(|id| id.as_uuid()))
    .bind(requested_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

/// One stage's result, as the prober reports it.
#[derive(Debug, Clone)]
pub struct StageResult {
    /// Which stage.
    pub stage: ProbeStage,
    /// Whether it passed.
    pub ok: bool,
    /// Round trip.
    pub latency_ms: Option<i32>,
    /// The server's exact response line. Already redacted by
    /// `tp_mail::smtp::redact_command` — never redacted at display time.
    pub server_response: Option<String>,
    /// A stable code.
    pub error_code: Option<String>,
    /// Structured context.
    pub detail: serde_json::Value,
}

/// Write one stage result.
///
/// `on conflict do nothing` on `(probe_id, stage_no)`: a retried probe must not
/// fail on a stage it already recorded.
pub async fn record_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    probe: MailboxProbeId,
    result: &StageResult,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mailbox_probe_stage \
           (id, workspace_id, probe_id, stage_no, stage_key, ok, latency_ms, \
            server_response, error_code, detail) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
         on conflict (probe_id, stage_no) do nothing",
    )
    .bind(MailboxProbeStageId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(probe.as_uuid())
    .bind(result.stage.number())
    .bind(result.stage.as_str())
    .bind(result.ok)
    .bind(result.latency_ms)
    .bind(result.server_response.as_deref())
    .bind(result.error_code.as_deref())
    .bind(&result.detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// What [`finish_probe`] records.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    /// `ok` | `partial` | `failed`.
    pub outcome: String,
    /// The first stage that failed, when one did.
    pub failing_stage: Option<ProbeStage>,
    /// Whether a message actually went out.
    pub probe_send: bool,
    /// Whether the verdict came from a receiver at a different provider.
    pub external_receiver: bool,
    /// The seed mailbox that received it, when there was one.
    pub seed_mailbox_id: Option<MailboxId>,
    /// The verbatim header.
    pub authentication_results: Option<String>,
    /// The `Received` chain.
    pub received_chain: Vec<String>,
    /// Non-fatal observations.
    pub warnings: Vec<String>,
}

/// Close a probe.
pub async fn finish_probe(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    probe: MailboxProbeId,
    outcome: &ProbeOutcome,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    let mailbox = sqlx::query_scalar::<_, uuid::Uuid>(
        "update mailbox_probe set outcome = $3, failing_stage = $4, probe_send = $5, \
                external_receiver = $6, seed_mailbox_id = $7, \
                authentication_results = $8, received_chain = $9, warnings = $10, \
                finished_at = $11 \
          where workspace_id = $1 and id = $2 returning mailbox_id",
    )
    .bind(workspace.as_uuid())
    .bind(probe.as_uuid())
    .bind(&outcome.outcome)
    .bind(outcome.failing_stage.map(ProbeStage::as_str))
    .bind(outcome.probe_send)
    .bind(outcome.external_receiver)
    .bind(outcome.seed_mailbox_id.map(|id| id.as_uuid()))
    .bind(outcome.authentication_results.as_deref())
    .bind(&outcome.received_chain)
    .bind(&outcome.warnings)
    .bind(at)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(id) = mailbox {
        sqlx::query("select refresh_mailbox_auth_readiness($1,$2)")
            .bind(workspace.as_uuid())
            .bind(id)
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// A restored mailbox may have probe history without a materialized gate.
/// Missing or incomplete evidence is never sufficient to start a campaign.
pub async fn reply_ingestion_ready(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<bool>, DbError> {
    let outcome = sqlx::query_scalar::<_, Option<String>>(
        "select coalesce(
            (select outcome from mailbox_readiness_state
              where workspace_id = $1 and mailbox_id = $2 and gate_key = 'imap_smtp_authenticate'),
            refresh_mailbox_auth_readiness($1,$2))",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(match outcome.as_deref() {
        Some("pass") => Some(true),
        Some("fail") => Some(false),
        _ => None,
    })
}

/// A mailbox's probes, newest first.
pub async fn probes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    limit: i64,
) -> Result<Vec<ProbeRow>, DbError> {
    sqlx::query_as::<_, ProbeRow>(
        "select id, workspace_id, mailbox_id, kind, outcome, failing_stage, probe_send, \
                external_receiver, authentication_results, received_chain, warnings, \
                started_at, finished_at \
           from mailbox_probe where workspace_id = $1 and mailbox_id = $2 \
          order by started_at desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One probe's stages, in order.
pub async fn probe_stages(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    probe: MailboxProbeId,
) -> Result<Vec<ProbeStageRow>, DbError> {
    sqlx::query_as::<_, ProbeStageRow>(
        "select id, probe_id, stage_no, stage_key, ok, latency_ms, server_response, \
                error_code, detail \
           from mailbox_probe_stage where workspace_id = $1 and probe_id = $2 \
          order by stage_no",
    )
    .bind(workspace.as_uuid())
    .bind(probe.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Authentication failures in the trailing window, for the `no_recent_auth_errors`
/// readiness gate.
pub async fn recent_auth_failures(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    since: DateTime<Utc>,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from mailbox_probe_stage s \
           join mailbox_probe p on p.id = s.probe_id \
          where s.workspace_id = $1 and p.mailbox_id = $2 \
            and s.stage_key in ('imap_auth','smtp_auth') and not s.ok \
            and s.created_at >= $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(since)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

// ── transitions ─────────────────────────────────────────────────────────────

/// Record one state change with its reason and evidence.
///
/// Every transition carries a reason code so "why is this mailbox not sending"
/// is one click, not an investigation.
#[allow(
    clippy::too_many_arguments,
    reason = "the transition row's own columns; the evidence and the actor genuinely \
              differ per call site"
)]
pub async fn record_transition(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    dimension: &str,
    from_value: Option<&str>,
    to_value: &str,
    reason_code: &str,
    reason_detail: Option<&str>,
    evidence: &serde_json::Value,
    actor_kind: &str,
    actor_user_id: Option<UserId>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mailbox_status_transition \
           (id, workspace_id, mailbox_id, dimension, from_value, to_value, reason_code, \
            reason_detail, evidence, actor_kind, actor_user_id, occurred_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(StatusTransitionId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(dimension)
    .bind(from_value)
    .bind(to_value)
    .bind(reason_code)
    .bind(reason_detail)
    .bind(evidence)
    .bind(actor_kind)
    .bind(actor_user_id.map(|id| id.as_uuid()))
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// One recorded transition, as the mailbox timeline renders it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TransitionRow {
    /// Which axis changed: status, warmup, readiness, circuit, rotation.
    pub dimension: String,
    /// Where it came from.
    pub from_value: Option<String>,
    /// Where it went.
    pub to_value: String,
    /// The stable reason code.
    pub reason_code: String,
    /// Free text.
    pub reason_detail: Option<String>,
    /// The snapshot behind the decision.
    pub evidence: serde_json::Value,
    /// `user` | `api_key` | `system` | `job`.
    pub actor_kind: String,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// A mailbox's timeline, newest first.
pub async fn transitions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    limit: i64,
) -> Result<Vec<TransitionRow>, DbError> {
    sqlx::query_as::<_, TransitionRow>(
        "select dimension, from_value, to_value, reason_code, reason_detail, evidence, \
                actor_kind, occurred_at \
           from mailbox_status_transition \
          where workspace_id = $1 and mailbox_id = $2 \
          order by occurred_at desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── aliases ─────────────────────────────────────────────────────────────────

/// One row of `mailbox_alias`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AliasRow {
    /// Primary key.
    pub id: MailboxAliasId,
    /// The mailbox this sends as.
    pub mailbox_id: MailboxId,
    /// The address.
    pub email: String,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// Whether the provider confirmed we may send as this.
    pub verified: bool,
    /// How it was confirmed.
    pub verification_method: Option<String>,
    /// When.
    pub created_at: DateTime<Utc>,
}

/// The columns an alias read selects.
macro_rules! alias_columns {
    () => {
        "id, mailbox_id, email, sender_first_name, sender_last_name, verified, \
         verification_method, created_at"
    };
}

/// Add a send-as identity.
///
/// The unique index is on `(workspace_id, email_normalised)` as well as
/// `(mailbox_id, email_normalised)`: one address is one identity per workspace,
/// whether it is a mailbox or an alias, so two mailboxes cannot both claim it.
pub async fn insert_alias(
    conn: &mut PgConnection,
    id: MailboxAliasId,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    email: &str,
    first_name: Option<&str>,
    last_name: Option<&str>,
    created_by: Option<UserId>,
) -> Result<AliasRow, DbError> {
    sqlx::query_as::<_, AliasRow>(concat!(
        "insert into mailbox_alias \
           (id, workspace_id, mailbox_id, email, sender_first_name, sender_last_name, created_by) \
         values ($1,$2,$3,$4,$5,$6,$7) returning ",
        alias_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(email)
    .bind(first_name)
    .bind(last_name)
    .bind(created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// A mailbox's aliases.
pub async fn aliases(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Vec<AliasRow>, DbError> {
    sqlx::query_as::<_, AliasRow>(concat!(
        "select ",
        alias_columns!(),
        " from mailbox_alias \
          where workspace_id = $1 and mailbox_id = $2 and deleted_at is null \
          order by email_normalised"
    ))
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Mark an alias verified.
pub async fn verify_alias(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxAliasId,
    method: &str,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_alias set verified = true, verified_at = $4, verification_method = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(method)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Remove an alias.
pub async fn delete_alias(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxAliasId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update mailbox_alias set deleted_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

// ── folders and the IDLE lease ──────────────────────────────────────────────

/// One row of `mailbox_folder`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FolderRow {
    /// Primary key.
    pub id: MailboxFolderId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// The wire form (modified UTF-7), which is what `SELECT` takes.
    pub folder_raw_name: String,
    /// The decoded name, for display.
    pub folder_name: String,
    /// `inbox` | `sent` | `junk` | `archive` | `drafts` | `trash` | `all` | `other`.
    pub role: String,
    /// UIDVALIDITY as served.
    pub uid_validity: i64,
    /// The highest UID we have ingested.
    pub last_seen_uid: i64,
    /// CONDSTORE's MODSEQ, when the server offers it.
    pub highest_modseq: Option<i64>,
    /// Incremented on every UIDVALIDITY change, stamped onto ingested messages
    /// so a stale `(uid_validity, uid)` reference is detectable.
    pub resync_generation: i32,
    /// `never_synced` | `backfilling` | `incremental` | `paused` | `error`.
    pub sync_state: String,
    /// Whether the server advertised IDLE for this folder.
    pub idle_supported: Option<bool>,
    /// The worker instance currently holding the IDLE socket.
    pub idle_holder: Option<uuid::Uuid>,
    /// When that claim lapses.
    pub idle_lease_expires_at: Option<DateTime<Utc>>,
    /// When the scheduler should poll.
    pub next_sync_at: DateTime<Utc>,
    /// Consecutive failures.
    pub consecutive_errors: i32,
}

/// The columns a folder read selects.
macro_rules! folder_columns {
    () => {
        "id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, uid_validity, \
         last_seen_uid, highest_modseq, resync_generation, sync_state, idle_supported, \
         idle_holder, idle_lease_expires_at, next_sync_at, consecutive_errors"
    };
}

/// Register a folder discovered by `LIST`, or refresh what we know about it.
///
/// A UIDVALIDITY change is **not** handled here: it invalidates every stored
/// UID and the correct response is a bounded backfill, which is
/// [`record_uid_validity_change`].
pub async fn upsert_folder(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    raw_name: &str,
    display_name: &str,
    role: &str,
    uid_validity: i64,
    idle_supported: Option<bool>,
) -> Result<FolderRow, DbError> {
    sqlx::query_as::<_, FolderRow>(concat!(
        "insert into mailbox_folder \
           (id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, \
            uid_validity, idle_supported) \
         values ($1,$2,$3,$4,$5,$6,$7,$8) \
         on conflict (mailbox_id, folder_raw_name) do update \
            set folder_name = excluded.folder_name, \
                role = excluded.role, \
                idle_supported = excluded.idle_supported, \
                updated_at = now() \
         returning ",
        folder_columns!()
    ))
    .bind(MailboxFolderId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(raw_name)
    .bind(display_name)
    .bind(role)
    .bind(uid_validity)
    .bind(idle_supported)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// A mailbox's folders.
pub async fn folders(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Vec<FolderRow>, DbError> {
    sqlx::query_as::<_, FolderRow>(concat!(
        "select ",
        folder_columns!(),
        " from mailbox_folder where workspace_id = $1 and mailbox_id = $2 \
          order by role, folder_name"
    ))
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record a server-side folder rebuild and open a bounded backfill window.
///
/// The bound matters: an unbounded refetch on a large mailbox is a multi-hour
/// stall that looks like a hang, and messages older than the window are already
/// ingested and keyed by `Message-ID`.
pub async fn record_uid_validity_change(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    folder: MailboxFolderId,
    new_uid_validity: i64,
    backfill_from: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_folder \
            set uid_validity_previous = uid_validity, \
                uid_validity = $3, \
                uid_validity_changed_at = $5, \
                uid_validity_change_count = uid_validity_change_count + 1, \
                resync_generation = resync_generation + 1, \
                last_seen_uid = 0, \
                backfill_from = $4, \
                backfill_complete = false, \
                sync_state = 'backfilling', \
                updated_at = now() \
          where workspace_id = $1 and id = $2 and uid_validity <> $3",
    )
    .bind(workspace.as_uuid())
    .bind(folder.as_uuid())
    .bind(new_uid_validity)
    .bind(backfill_from)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Advance a folder's incremental cursor.
pub async fn advance_folder_cursor(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    folder: MailboxFolderId,
    last_seen_uid: i64,
    highest_modseq: Option<i64>,
    next_sync_at: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_folder \
            set last_seen_uid = greatest(last_seen_uid, $3), \
                highest_modseq = coalesce($4, highest_modseq), \
                sync_state = 'incremental', consecutive_errors = 0, \
                last_sync_at = $6, next_sync_at = $5, updated_at = now() \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(folder.as_uuid())
    .bind(last_seen_uid)
    .bind(highest_modseq)
    .bind(next_sync_at)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Take the IDLE lease on a folder, if nobody live holds it.
///
/// **One conditional `UPDATE`, no open transaction, no held connection.** The
/// supervisor takes a lease, releases the pooled connection, and then owns
/// nothing but a socket for the length of the IDLE. A design that held a
/// database connection per watched mailbox exhausts a default pool at twenty
/// mailboxes, which is a small estate.
///
/// Returns `true` when this holder now owns the lease.
pub async fn claim_idle_lease(
    conn: &mut PgConnection,
    folder: MailboxFolderId,
    holder: uuid::Uuid,
    lease_until: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    // outhey:cross-tenant-ok the IDLE supervisor is instance-wide and leases by folder
    // id; the id came from `due_for_idle`, which is itself system-scoped.
    let result = sqlx::query(
        "update mailbox_folder set idle_holder = $2, idle_lease_expires_at = $3 \
          where id = $1 \
            and (idle_holder is null or idle_holder = $2 or idle_lease_expires_at <= $4)",
    )
    .bind(folder.as_uuid())
    .bind(holder)
    .bind(lease_until)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Give up the IDLE lease.
///
/// Fenced on `idle_holder`: a worker whose lease was already stolen affects
/// zero rows and does not clear somebody else's claim.
pub async fn release_idle_lease(
    conn: &mut PgConnection,
    folder: MailboxFolderId,
    holder: uuid::Uuid,
) -> Result<bool, DbError> {
    // outhey:cross-tenant-ok see `claim_idle_lease`.
    let result = sqlx::query(
        "update mailbox_folder set idle_holder = null, idle_lease_expires_at = null \
          where id = $1 and idle_holder = $2",
    )
    .bind(folder.as_uuid())
    .bind(holder)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Folders that want an IDLE watcher: no live lease, IDLE advertised, mailbox
/// active.
// outhey:cross-tenant-ok the IDLE supervisor is an instance-wide background service;
// each dispatched job is enqueued with its own workspace.
pub async fn due_for_idle(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<FolderRow>, DbError> {
    sqlx::query_as::<_, FolderRow>(concat!(
        "select f.",
        folder_columns!(),
        " from mailbox_folder f \
           join mailbox m on m.id = f.mailbox_id \
          where m.deleted_at is null and m.status = 'active' \
            and f.role in ('inbox','junk') \
            and coalesce(f.idle_supported, false) \
            and (f.idle_holder is null or f.idle_lease_expires_at <= $1) \
          order by f.next_sync_at limit $2"
    ))
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── health signals ──────────────────────────────────────────────────────────

/// One row of the `health_signal` catalogue.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignalDefinitionRow {
    /// Stable key.
    pub key: String,
    /// Operator-facing label.
    pub label: String,
    /// Where the number comes from, rendered verbatim in the audit panel.
    pub source_description: String,
    /// `trailing_sends` | `trailing_hours` | `trailing_days` | `live`.
    pub window_kind: String,
    /// The window's size in that unit.
    pub window_value: i32,
    /// `lower_is_better` | `higher_is_better` | `binary_clear`.
    pub direction: String,
    /// Warn threshold, after any workspace override.
    pub threshold_warn: Option<f64>,
    /// Act threshold, after any workspace override.
    pub threshold_action: Option<f64>,
    /// What happens at the act threshold.
    pub action_at_threshold: String,
    /// Whether this signal can move the rotation multiplier at all.
    pub affects_rotation: bool,
    /// Whether it is a gate (zeroes the weight) rather than a multiplier.
    pub is_gate: bool,
    /// Below this many events the signal reports `no_data`, never a ratio
    /// computed from four events.
    pub min_sample: i32,
    /// The honest limit, printed on the ladder itself.
    pub stated_limit: Option<String>,
    /// What cannot be measured here, and why.
    pub unmeasurable_note: Option<String>,
    /// Whether the workspace turned it off.
    pub enabled: bool,
    /// The multiplier to apply when over threshold, when the workspace set one.
    pub penalty_multiplier: Option<f64>,
}

/// The nine signals as this workspace has them configured.
// outhey:cross-tenant-ok `health_signal` is a seeded instance catalogue registered in
// `rls_exempt_table`; the tenant half is the left-joined policy table.
pub async fn signal_definitions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<SignalDefinitionRow>, DbError> {
    sqlx::query_as::<_, SignalDefinitionRow>(
        "select s.key, s.label, s.source_description, s.window_kind, s.window_value, \
                s.direction, \
                coalesce(p.threshold_warn, s.threshold_warn)::float8   as threshold_warn, \
                coalesce(p.threshold_action, s.threshold_action)::float8 as threshold_action, \
                s.action_at_threshold, s.affects_rotation, s.is_gate, s.min_sample, \
                s.stated_limit, s.unmeasurable_note, \
                coalesce(p.enabled, true) as enabled, \
                p.penalty_multiplier::float8 as penalty_multiplier \
           from health_signal s \
           left join workspace_health_signal_policy p \
             on p.signal_key = s.key and p.workspace_id = $1 \
          where s.active order by s.display_order, s.key",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One computed signal value.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignalValueRow {
    /// The signal.
    pub signal_key: String,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// Why there is no number, when there is not.
    pub no_data_reason: Option<String>,
    /// The number, `None` unless `state = "measured"`.
    pub value: Option<f64>,
    /// The numerator, for the evidence link.
    pub numerator: Option<i64>,
    /// The denominator.
    pub denominator: Option<i64>,
    /// Share of the window's volume this measurement actually covers.
    pub coverage_rate: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// How many rows the evidence query returns. A test asserts this matches.
    pub evidence_count: Option<i64>,
    /// The evidence query itself, as structured parameters.
    pub evidence_query: serde_json::Value,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
}

/// What [`upsert_signal`] writes.
#[derive(Debug, Clone)]
pub struct NewSignalValue {
    /// The signal.
    pub signal_key: String,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// Why there is no number.
    pub no_data_reason: Option<String>,
    /// The number.
    pub value: Option<f64>,
    /// Numerator.
    pub numerator: Option<i64>,
    /// Denominator.
    pub denominator: Option<i64>,
    /// Coverage share.
    pub coverage_rate: Option<f64>,
    /// Window start.
    pub window_start: Option<DateTime<Utc>>,
    /// Window end.
    pub window_end: Option<DateTime<Utc>>,
    /// The warn threshold in force.
    pub threshold_warn: Option<f64>,
    /// The act threshold in force.
    pub threshold_action: Option<f64>,
    /// The severity class.
    pub severity: String,
    /// What the evidence is.
    pub evidence_kind: Option<String>,
    /// How many rows it returns.
    pub evidence_count: Option<i64>,
    /// The query parameters.
    pub evidence_query: serde_json::Value,
    /// Free text.
    pub detail: Option<String>,
}

/// Store one computed signal.
pub async fn upsert_signal(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    new: &NewSignalValue,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mailbox_health_signal \
           (id, workspace_id, mailbox_id, signal_key, state, no_data_reason, value, \
            numerator, denominator, coverage_rate, window_start, window_end, \
            threshold_warn, threshold_action, severity, evidence_kind, evidence_count, \
            evidence_query, detail, computed_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) \
         on conflict (mailbox_id, signal_key) do update \
            set state = excluded.state, no_data_reason = excluded.no_data_reason, \
                value = excluded.value, numerator = excluded.numerator, \
                denominator = excluded.denominator, coverage_rate = excluded.coverage_rate, \
                window_start = excluded.window_start, window_end = excluded.window_end, \
                threshold_warn = excluded.threshold_warn, \
                threshold_action = excluded.threshold_action, \
                severity = excluded.severity, evidence_kind = excluded.evidence_kind, \
                evidence_count = excluded.evidence_count, \
                evidence_query = excluded.evidence_query, detail = excluded.detail, \
                computed_at = excluded.computed_at",
    )
    .bind(HealthSignalId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(&new.signal_key)
    .bind(&new.state)
    .bind(new.no_data_reason.as_deref())
    .bind(new.value)
    .bind(new.numerator)
    .bind(new.denominator)
    .bind(new.coverage_rate)
    .bind(new.window_start)
    .bind(new.window_end)
    .bind(new.threshold_warn)
    .bind(new.threshold_action)
    .bind(&new.severity)
    .bind(new.evidence_kind.as_deref())
    .bind(new.evidence_count)
    .bind(&new.evidence_query)
    .bind(new.detail.as_deref())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every signal currently computed for a mailbox.
pub async fn signals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Vec<SignalValueRow>, DbError> {
    sqlx::query_as::<_, SignalValueRow>(
        "select signal_key, state, no_data_reason, value::float8 as value, numerator, \
                denominator, coverage_rate::float8 as coverage_rate, severity, \
                evidence_count, evidence_query, computed_at \
           from mailbox_health_signal where workspace_id = $1 and mailbox_id = $2 \
          order by signal_key",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── rotation multiplier ladder ──────────────────────────────────────────────

/// The header row of one ladder computation.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RotationWeightRow {
    /// Primary key.
    pub id: RotationWeightId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// The product of the rungs. Never above 1.0, never renormalised.
    pub weight: f64,
    /// How many of the signals were actually measured.
    pub measured_signal_count: i16,
    /// How many there are.
    pub total_signal_count: i16,
    /// Whether coverage was too thin to trust the product.
    pub coverage_floor_applied: bool,
    /// The conservative ramp allowance used instead, when it was.
    pub fallback_allowance: Option<i32>,
    /// Whether a gate zeroed it.
    pub gate_applied: bool,
    /// Which signal gated it.
    pub gate_signal_key: Option<String>,
    /// Why.
    pub gate_reason: Option<String>,
    /// When.
    pub computed_at: DateTime<Utc>,
}

/// One rung of the ladder.
#[derive(Debug, Clone)]
pub struct NewRotationRung {
    /// Render order.
    pub rung_index: i16,
    /// The signal this rung is attached to.
    pub signal_key: String,
    /// The multiplier. **`None` means unmeasured** and renders as an em dash,
    /// never as `1.00` — treating an unmeasured signal as neutral is the
    /// optimism the coverage floor exists to refuse.
    pub multiplier: Option<f64>,
    /// Whether this rung is a gate.
    pub is_gate: bool,
    /// Why it gated.
    pub gate_reason: Option<String>,
    /// `measured` | `no_data` | `not_applicable`.
    pub signal_state: String,
    /// The value behind the multiplier.
    pub signal_value: Option<f64>,
    /// The threshold it was compared against.
    pub threshold_applied: Option<f64>,
    /// The number of rows the evidence query returns. A test asserts it matches.
    pub evidence_count: Option<i64>,
    /// The evidence query parameters.
    pub evidence_query: serde_json::Value,
    /// Free text.
    pub note: Option<String>,
}

/// One whole ladder computation.
#[derive(Debug, Clone)]
pub struct NewRotationWeight {
    /// The id.
    pub id: RotationWeightId,
    /// The product.
    pub weight: f64,
    /// Measured signals.
    pub measured_signal_count: i16,
    /// Total signals.
    pub total_signal_count: i16,
    /// Whether the floor applied.
    pub coverage_floor_applied: bool,
    /// The conservative allowance used instead.
    pub fallback_allowance: Option<i32>,
    /// Whether a gate applied.
    pub gate_applied: bool,
    /// Which signal.
    pub gate_signal_key: Option<String>,
    /// Why.
    pub gate_reason: Option<String>,
    /// The rungs, in order.
    pub rungs: Vec<NewRotationRung>,
}

/// Store a ladder computation and make it current.
///
/// Append-only with a partial unique index on `is_current`: history is free,
/// and "what would change it" can replay a past computation with one input
/// replaced.
pub async fn insert_rotation_weight(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    new: &NewRotationWeight,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_rotation_weight set is_current = false \
          where workspace_id = $1 and mailbox_id = $2 and is_current",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into mailbox_rotation_weight \
           (id, workspace_id, mailbox_id, weight, is_current, measured_signal_count, \
            total_signal_count, coverage_floor_applied, fallback_allowance, \
            gate_applied, gate_signal_key, gate_reason, computed_at) \
         values ($1,$2,$3,$4,true,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(new.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(new.weight)
    .bind(new.measured_signal_count)
    .bind(new.total_signal_count)
    .bind(new.coverage_floor_applied)
    .bind(new.fallback_allowance)
    .bind(new.gate_applied)
    .bind(new.gate_signal_key.as_deref())
    .bind(new.gate_reason.as_deref())
    .bind(at)
    .execute(&mut *conn)
    .await?;

    for rung in &new.rungs {
        sqlx::query(
            "insert into mailbox_rotation_rung \
               (id, workspace_id, rotation_weight_id, rung_index, signal_key, multiplier, \
                is_gate, gate_reason, signal_state, signal_value, threshold_applied, \
                evidence_count, evidence_query, note) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        )
        .bind(RotationRungId::new().as_uuid())
        .bind(workspace.as_uuid())
        .bind(new.id.as_uuid())
        .bind(rung.rung_index)
        .bind(&rung.signal_key)
        .bind(rung.multiplier)
        .bind(rung.is_gate)
        .bind(rung.gate_reason.as_deref())
        .bind(&rung.signal_state)
        .bind(rung.signal_value)
        .bind(rung.threshold_applied)
        .bind(rung.evidence_count)
        .bind(&rung.evidence_query)
        .bind(rung.note.as_deref())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The current ladder for a mailbox.
pub async fn current_rotation_weight(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<RotationWeightRow>, DbError> {
    sqlx::query_as::<_, RotationWeightRow>(
        "select id, mailbox_id, weight::float8 as weight, measured_signal_count, \
                total_signal_count, coverage_floor_applied, fallback_allowance, \
                gate_applied, gate_signal_key, gate_reason, computed_at \
           from mailbox_rotation_weight \
          where workspace_id = $1 and mailbox_id = $2 and is_current",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ── readiness gates ─────────────────────────────────────────────────────────

/// One row of the `readiness_gate` catalogue, with this workspace's policy.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GateDefinitionRow {
    /// Stable key.
    pub key: String,
    /// `connection` | `authentication` | `warmup` | `compliance` | `reputation`.
    pub family: String,
    /// Operator-facing label.
    pub label: String,
    /// What the panel shows as proof.
    pub evidence_label: String,
    /// `hard` | `conditional` | `advisory` | `informational`, after override.
    pub hardness: String,
    /// The threshold in force.
    pub threshold: serde_json::Value,
    /// The one-line fix.
    pub fix_hint: String,
    /// Whether the workspace turned it off.
    pub enabled: bool,
}

/// The gates as this workspace has them configured.
// outhey:cross-tenant-ok `readiness_gate` is a seeded instance catalogue registered in
// `rls_exempt_table`; the tenant half is the left-joined policy table.
pub async fn gate_definitions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<GateDefinitionRow>, DbError> {
    sqlx::query_as::<_, GateDefinitionRow>(
        "select g.key, g.family, g.label, g.evidence_label, \
                coalesce(p.hardness_override, g.hardness) as hardness, \
                coalesce(p.threshold, g.default_threshold) as threshold, \
                g.fix_hint, coalesce(p.enabled, true) as enabled \
           from readiness_gate g \
           left join workspace_readiness_gate_policy p \
             on p.gate_key = g.key and p.workspace_id = $1 \
          where g.active order by g.display_order, g.key",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One gate's outcome for one mailbox.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReadinessStateRow {
    /// The gate.
    pub gate_key: String,
    /// `pass` | `fail` | `unverified` | `no_data` | `not_applicable`.
    pub outcome: String,
    /// The hardness in force when it was evaluated.
    pub hardness: String,
    /// Whether this gate is holding the mailbox back right now.
    pub blocking: bool,
    /// The measured value.
    pub value: serde_json::Value,
    /// What it was compared against.
    pub threshold: serde_json::Value,
    /// One line of explanation.
    pub detail: Option<String>,
    /// The proof.
    pub evidence: serde_json::Value,
    /// How many rows the evidence has.
    pub evidence_count: Option<i64>,
    /// When.
    pub evaluated_at: DateTime<Utc>,
    /// Days until this is expected to pass, when that is computable.
    pub eta_days: Option<i32>,
}

/// What [`upsert_readiness`] writes.
#[derive(Debug, Clone)]
pub struct NewReadinessState {
    /// The gate.
    pub gate_key: String,
    /// The outcome.
    pub outcome: String,
    /// The hardness in force.
    pub hardness: String,
    /// Whether it blocks. The schema asserts the rule; this must agree with it.
    pub blocking: bool,
    /// The measured value.
    pub value: serde_json::Value,
    /// The threshold.
    pub threshold: serde_json::Value,
    /// One line.
    pub detail: Option<String>,
    /// The proof.
    pub evidence: serde_json::Value,
    /// Row count of the proof.
    pub evidence_count: Option<i64>,
    /// Days remaining.
    pub eta_days: Option<i32>,
}

/// Store one gate outcome.
pub async fn upsert_readiness(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    new: &NewReadinessState,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mailbox_readiness_state \
           (id, workspace_id, mailbox_id, gate_key, outcome, hardness, blocking, value, \
            threshold, detail, evidence, evidence_count, evaluated_at, \
            last_pass_at, last_fail_at, eta_days) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, \
                 case when $5 = 'pass' then $13 else null end, \
                 case when $5 = 'fail' then $13 else null end, $14) \
         on conflict (mailbox_id, gate_key) do update \
            set outcome = excluded.outcome, hardness = excluded.hardness, \
                blocking = excluded.blocking, value = excluded.value, \
                threshold = excluded.threshold, detail = excluded.detail, \
                evidence = excluded.evidence, evidence_count = excluded.evidence_count, \
                evaluated_at = excluded.evaluated_at, eta_days = excluded.eta_days, \
                last_pass_at = case when excluded.outcome = 'pass' \
                                    then excluded.evaluated_at \
                                    else mailbox_readiness_state.last_pass_at end, \
                last_fail_at = case when excluded.outcome = 'fail' \
                                    then excluded.evaluated_at \
                                    else mailbox_readiness_state.last_fail_at end",
    )
    .bind(ReadinessStateId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(&new.gate_key)
    .bind(&new.outcome)
    .bind(&new.hardness)
    .bind(new.blocking)
    .bind(&new.value)
    .bind(&new.threshold)
    .bind(new.detail.as_deref())
    .bind(&new.evidence)
    .bind(new.evidence_count)
    .bind(at)
    .bind(new.eta_days)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every gate outcome for a mailbox.
pub async fn readiness(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Vec<ReadinessStateRow>, DbError> {
    sqlx::query_as::<_, ReadinessStateRow>(
        "select gate_key, outcome, hardness, blocking, value, threshold, detail, \
                evidence, evidence_count, evaluated_at, eta_days \
           from mailbox_readiness_state where workspace_id = $1 and mailbox_id = $2 \
          order by gate_key",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── daily allowance ─────────────────────────────────────────────────────────

/// One row of `mailbox_allowance`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AllowanceRow {
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// The local day.
    pub on_date: NaiveDate,
    /// Which ramp day this was.
    pub ramp_day: i32,
    /// Whether the day accrued a ramp day.
    pub accrued: bool,
    /// What made it accrue.
    pub accrual_reason: Option<String>,
    /// Ramp start.
    pub ramp_start: i32,
    /// Ramp step.
    pub ramp_step: i32,
    /// Ramp ceiling.
    pub ramp_ceiling: i32,
    /// The penalty multiplier in force.
    pub penalty_multiplier: f64,
    /// The ramp's own number, before penalties.
    pub base_allowance: i32,
    /// After penalties.
    pub effective_allowance: i32,
    /// Reserved for warmup off the top.
    pub warmup_reserved: i32,
    /// What campaigns may use.
    pub campaign_allowance: i32,
    /// Which cap actually bound the result. Named so the panel can say it.
    pub limiting_factor: String,
    /// Campaign sends so far today.
    pub campaign_sent: i32,
    /// Warmup sends so far today.
    pub warmup_sent: i32,
}

/// What [`upsert_allowance`] writes.
#[derive(Debug, Clone)]
pub struct NewAllowance {
    /// The local day.
    pub on_date: NaiveDate,
    /// Ramp day.
    pub ramp_day: i32,
    /// Whether it accrued.
    pub accrued: bool,
    /// Why.
    pub accrual_reason: Option<String>,
    /// Ramp start.
    pub ramp_start: i32,
    /// Ramp step.
    pub ramp_step: i32,
    /// Ramp ceiling.
    pub ramp_ceiling: i32,
    /// The multiplier in force.
    pub penalty_multiplier: f64,
    /// Before penalties.
    pub base_allowance: i32,
    /// After penalties.
    pub effective_allowance: i32,
    /// Reserved for warmup.
    pub warmup_reserved: i32,
    /// Left for campaigns.
    pub campaign_allowance: i32,
    /// Which cap bound it.
    pub limiting_factor: String,
}

/// Store today's allowance.
///
/// One row per mailbox per day, so every past day's ceiling is auditable
/// against what was actually sent (design-ux-flows §2.5.2). The counters
/// (`campaign_sent`, `warmup_sent`) are **not** overwritten by a recompute:
/// they are what happened, and the allowance is what was permitted.
pub async fn upsert_allowance(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    new: &NewAllowance,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mailbox_allowance \
           (workspace_id, mailbox_id, on_date, ramp_day, accrued, accrual_reason, \
            ramp_start, ramp_step, ramp_ceiling, penalty_multiplier, base_allowance, \
            effective_allowance, warmup_reserved, campaign_allowance, limiting_factor, \
            computed_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
         on conflict (mailbox_id, on_date) do update \
            set ramp_day = excluded.ramp_day, accrued = excluded.accrued, \
                accrual_reason = excluded.accrual_reason, \
                ramp_start = excluded.ramp_start, ramp_step = excluded.ramp_step, \
                ramp_ceiling = excluded.ramp_ceiling, \
                penalty_multiplier = excluded.penalty_multiplier, \
                base_allowance = excluded.base_allowance, \
                effective_allowance = excluded.effective_allowance, \
                warmup_reserved = excluded.warmup_reserved, \
                campaign_allowance = excluded.campaign_allowance, \
                limiting_factor = excluded.limiting_factor, \
                computed_at = excluded.computed_at",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(new.on_date)
    .bind(new.ramp_day)
    .bind(new.accrued)
    .bind(new.accrual_reason.as_deref())
    .bind(new.ramp_start)
    .bind(new.ramp_step)
    .bind(new.ramp_ceiling)
    .bind(new.penalty_multiplier)
    .bind(new.base_allowance)
    .bind(new.effective_allowance)
    .bind(new.warmup_reserved)
    .bind(new.campaign_allowance)
    .bind(&new.limiting_factor)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// The stored allowance for one mailbox on one day.
pub async fn allowance(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    on_date: NaiveDate,
) -> Result<Option<AllowanceRow>, DbError> {
    sqlx::query_as::<_, AllowanceRow>(
        "select mailbox_id, on_date, ramp_day, accrued, accrual_reason, ramp_start, \
                ramp_step, ramp_ceiling, penalty_multiplier::float8 as penalty_multiplier, \
                base_allowance, effective_allowance, warmup_reserved, campaign_allowance, \
                limiting_factor, campaign_sent, warmup_sent \
           from mailbox_allowance \
          where workspace_id = $1 and mailbox_id = $2 and on_date = $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(on_date)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// How many ramp days this mailbox has actually accrued.
///
/// Idle days do not count: a mailbox does not become more trustworthy by
/// waiting, and pretending otherwise is the same lie as a vanity score.
pub async fn accrued_ramp_days(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from mailbox_allowance \
          where workspace_id = $1 and mailbox_id = $2 and accrued",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// How many ramp days accrued **strictly before** `on_date`.
///
/// [`accrued_ramp_days`] counts every accrued row, today's included, which is
/// the right answer for "how far along is this mailbox" and the wrong one for
/// "which ramp day is today". Computing today's `ramp_day` from the unfiltered
/// count is order-dependent: before today's row is written the count excludes
/// today, and after it is written it includes it, so the same day would be
/// ramp day *N* on the tick's first pass and *N+1* on its second. Counting the
/// days before today and adding today's own accrual makes the answer a
/// function of the data rather than of how many times the tick has run.
pub async fn accrued_ramp_days_before(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    on_date: NaiveDate,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from mailbox_allowance \
          where workspace_id = $1 and mailbox_id = $2 and accrued and on_date < $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(on_date)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// What this mailbox actually sent on one local day: `(campaign, warmup)`.
///
/// The accrual input. `mailbox_daily` is the counter the send path maintains —
/// [`super::scheduled_send::reserve_mailbox_day`] increments `campaign_sent`
/// inside the same transaction that spends the slot — so a day with a row here
/// is a day the mailbox completed at least one outbound. A mailbox with no row
/// sent nothing, which is `(0, 0)` rather than an error: an absent counter and
/// a zeroed one mean the same thing to the ramp.
pub async fn day_send_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    local_day: NaiveDate,
) -> Result<(i32, i32), DbError> {
    sqlx::query_as::<_, (i32, i32)>(
        "select campaign_sent, warmup_sent from mailbox_daily \
          where workspace_id = $1 and mailbox_id = $2 and local_day = $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(local_day)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
    .map(|row| row.unwrap_or((0, 0)))
}

// ── vitals ──────────────────────────────────────────────────────────────────

/// One row of `mailbox_vitals`: does this mailbox work *right now*.
///
/// Distinct from a health signal, which is how it has been behaving.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VitalsRow {
    /// Primary key.
    pub id: VitalsId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Whether IMAP answered.
    pub imap_ok: bool,
    /// How fast.
    pub imap_latency_ms: Option<i32>,
    /// Whether SMTP answered.
    pub smtp_ok: bool,
    /// How fast.
    pub smtp_latency_ms: Option<i32>,
    /// Whether the OAuth token still works, when there is one.
    pub oauth_ok: Option<bool>,
    /// Storage used.
    pub quota_used_bytes: Option<i64>,
    /// Storage available.
    pub quota_limit_bytes: Option<i64>,
    /// Campaign sends today.
    pub sent_today: i32,
    /// Warmup sends today.
    pub warmup_sent_today: i32,
    /// The negotiated TLS version.
    pub tls_version: Option<String>,
    /// The negotiated cipher.
    pub tls_cipher: Option<String>,
    /// Whether the certificate chain verified.
    pub tls_verified: Option<bool>,
    /// Non-fatal observations.
    pub warnings: Vec<String>,
    /// When.
    pub checked_at: DateTime<Utc>,
}

/// What [`insert_vitals`] writes.
#[derive(Debug, Clone, Default)]
pub struct NewVitals {
    /// The probe that produced it, when there was one.
    pub probe_id: Option<MailboxProbeId>,
    /// IMAP reachable.
    pub imap_ok: bool,
    /// IMAP round trip.
    pub imap_latency_ms: Option<i32>,
    /// SMTP reachable.
    pub smtp_ok: bool,
    /// SMTP round trip.
    pub smtp_latency_ms: Option<i32>,
    /// OAuth still valid.
    pub oauth_ok: Option<bool>,
    /// Storage used.
    pub quota_used_bytes: Option<i64>,
    /// Storage available.
    pub quota_limit_bytes: Option<i64>,
    /// Campaign sends today.
    pub sent_today: i32,
    /// Warmup sends today.
    pub warmup_sent_today: i32,
    /// TLS version.
    pub tls_version: Option<String>,
    /// TLS cipher.
    pub tls_cipher: Option<String>,
    /// Chain verified.
    pub tls_verified: Option<bool>,
    /// Non-fatal observations.
    pub warnings: Vec<String>,
}

/// Store a vitals snapshot.
pub async fn insert_vitals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    new: &NewVitals,
    at: DateTime<Utc>,
) -> Result<VitalsId, DbError> {
    let id = VitalsId::new();
    sqlx::query(
        "insert into mailbox_vitals \
           (id, workspace_id, mailbox_id, probe_id, imap_ok, imap_latency_ms, smtp_ok, \
            smtp_latency_ms, oauth_ok, quota_used_bytes, quota_limit_bytes, sent_today, \
            warmup_sent_today, tls_version, tls_cipher, tls_verified, warnings, checked_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(new.probe_id.map(|id| id.as_uuid()))
    .bind(new.imap_ok)
    .bind(new.imap_latency_ms)
    .bind(new.smtp_ok)
    .bind(new.smtp_latency_ms)
    .bind(new.oauth_ok)
    .bind(new.quota_used_bytes)
    .bind(new.quota_limit_bytes)
    .bind(new.sent_today)
    .bind(new.warmup_sent_today)
    .bind(new.tls_version.as_deref())
    .bind(new.tls_cipher.as_deref())
    .bind(new.tls_verified)
    .bind(&new.warnings)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The most recent vitals snapshot.
pub async fn latest_vitals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<VitalsRow>, DbError> {
    sqlx::query_as::<_, VitalsRow>(
        "select id, mailbox_id, imap_ok, imap_latency_ms, smtp_ok, smtp_latency_ms, \
                oauth_ok, quota_used_bytes, quota_limit_bytes, sent_today, \
                warmup_sent_today, tls_version, tls_cipher, tls_verified, warnings, checked_at \
           from mailbox_vitals where workspace_id = $1 and mailbox_id = $2 \
          order by checked_at desc limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Estate counts for the capacity strip: total, sendable, needing attention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct EstateCounts {
    /// Every live mailbox.
    pub total: i64,
    /// Mailboxes whose status permits sending, and which are not retired,
    /// disabled or cooling.
    pub sendable: i64,
    /// Mailboxes in a fault state the operator must act on.
    pub needs_attention: i64,
    /// Distinct sending domains under the live mailboxes.
    pub domains: i64,
}

/// One query behind the capacity strip on every page.
pub async fn estate_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<EstateCounts, DbError> {
    sqlx::query_as::<_, EstateCounts>(
        "select count(*) as total, \
                count(*) filter ( \
                  where status = 'active' and enabled_for_campaigns and retired_at is null \
                    and (cooling_until is null or cooling_until <= $2) \
                    and daily_campaign_limit > 0) as sendable, \
                count(*) filter ( \
                  where status in ('needs_reauth','connection_error','dns_error','disconnected')) \
                  as needs_attention, \
                count(distinct domain_id) as domains \
           from mailbox where workspace_id = $1 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> MailboxRow {
        MailboxRow {
            id: MailboxId::new(),
            workspace_id: WorkspaceId::new(),
            domain_id: None,
            provider_tenant_id: None,
            tracking_domain_id: None,
            email: "ana@acme.com".to_owned(),
            provider: "imap_smtp".to_owned(),
            status: MailboxStatus::Active,
            status_reason: None,
            status_detail: serde_json::json!({}),
            status_changed_at: Utc::now(),
            enabled_for_campaigns: true,
            retired_at: None,
            retired_reason: None,
            cooling_until: None,
            cooling_reason: None,
            sender_first_name: Some("Ana".to_owned()),
            sender_last_name: Some("Rocha".to_owned()),
            reply_to: None,
            signature_html: None,
            daily_campaign_limit: 50,
            min_gap_across_campaigns_minutes: 1,
            send_window_timezone: "UTC".to_owned(),
            warmup_state: WarmupState::Ramping,
            tags: vec![],
            imap_host: Some("imap.acme.com".to_owned()),
            imap_port: Some(993),
            imap_security: Some("tls".to_owned()),
            imap_username: None,
            smtp_host: Some("smtp.acme.com".to_owned()),
            smtp_port: Some(587),
            smtp_security: Some("starttls".to_owned()),
            smtp_username: None,
            relay_provider: None,
            allow_insecure_transport: false,
            discovery_method: Some("mx_table".to_owned()),
            imap_capabilities: vec![],
            imap_idle_supported: Some(true),
            imap_condstore_supported: None,
            imap_move_supported: None,
            smtp_esmtp: vec![],
            smtp_max_message_bytes: None,
            supports_verp: None,
            esp: None,
            mx_host: None,
            circuit_state: "closed".to_owned(),
            circuit_failure_count: 0,
            circuit_reopen_at: None,
            oauth_scopes: vec![],
            oauth_expires_at: None,
            connected_at: None,
            last_success_at: None,
            last_error: None,
            last_probe_at: None,
            next_probe_at: None,
            first_send_at: None,
            ramp_started_on: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn only_active_permits_sending() {
        for status in MailboxStatus::ALL {
            assert_eq!(
                status.permits_sending(),
                *status == MailboxStatus::Active,
                "{} must not be treated as sendable",
                status.as_str()
            );
        }
    }

    #[test]
    fn every_status_round_trips_through_its_wire_spelling() {
        for status in MailboxStatus::ALL {
            assert_eq!(MailboxStatus::parse(status.as_str()), Some(*status));
        }
        assert_eq!(
            MailboxStatus::parse("sending_error"),
            None,
            "design-api §4.6.1 sketches this name; the migration shipped connection_error"
        );
    }

    #[test]
    fn a_healthy_mailbox_has_no_blockers() {
        assert!(row().sending_blockers(Utc::now()).is_empty());
    }

    #[test]
    fn orthogonal_facts_block_sending_without_changing_status() {
        // The failure this prevents: collapsing "retired" and "cooling" into
        // `status` so that a retired mailbox stops receiving too.
        let now = Utc::now();
        let mut retired = row();
        retired.retired_at = Some(now);
        assert_eq!(retired.status, MailboxStatus::Active);
        assert!(retired.sending_blockers(now).contains(&"retired"));

        let mut cooling = row();
        cooling.cooling_until = Some(now + chrono::Duration::hours(2));
        assert!(cooling.sending_blockers(now).contains(&"cooling"));

        let mut expired_cooling = row();
        expired_cooling.cooling_until = Some(now - chrono::Duration::hours(2));
        assert!(
            expired_cooling.sending_blockers(now).is_empty(),
            "a cooling window that has passed must stop blocking on its own"
        );
    }

    #[test]
    fn a_zero_daily_limit_is_a_named_blocker_not_a_silent_no_op() {
        let mut mailbox = row();
        mailbox.daily_campaign_limit = 0;
        assert!(
            mailbox
                .sending_blockers(Utc::now())
                .contains(&"daily_limit_zero"),
            "0 means do-not-use-for-campaigns and must say so"
        );
    }

    #[test]
    fn an_open_circuit_blocks_and_says_so() {
        let mut mailbox = row();
        mailbox.circuit_state = "open".to_owned();
        assert!(
            mailbox
                .sending_blockers(Utc::now())
                .contains(&"circuit_open")
        );
    }

    #[test]
    fn blockers_are_listed_together_rather_than_short_circuiting() {
        // "Why is this mailbox not sending" must answer completely: fixing one
        // reason and finding another is the worst version of this screen.
        let now = Utc::now();
        let mut mailbox = row();
        mailbox.status = MailboxStatus::NeedsReauth;
        mailbox.enabled_for_campaigns = false;
        mailbox.retired_at = Some(now);
        let blockers = mailbox.sending_blockers(now);
        assert!(blockers.contains(&"needs_reauth"));
        assert!(blockers.contains(&"disabled_for_campaigns"));
        assert!(blockers.contains(&"retired"));
    }

    #[test]
    fn sender_name_joins_the_halves_and_tolerates_either_being_absent() {
        let mut mailbox = row();
        assert_eq!(mailbox.sender_name().as_deref(), Some("Ana Rocha"));
        mailbox.sender_last_name = None;
        assert_eq!(mailbox.sender_name().as_deref(), Some("Ana"));
        mailbox.sender_first_name = None;
        assert_eq!(mailbox.sender_name(), None);
    }

    #[test]
    fn an_empty_patch_is_a_no_op_rather_than_a_write() {
        assert!(MailboxPatch::default().is_empty());
        let clearing = MailboxPatch {
            signature_html: Some(None),
            ..MailboxPatch::default()
        };
        assert!(
            !clearing.is_empty(),
            "an explicit null is a change, not an absence"
        );
    }

    #[test]
    fn blank_means_unchanged_is_representable_and_distinct_from_clearing() {
        // design-api §4.6.4: the parity target resets blanks to defaults on bulk
        // edit and silently wipes signatures. These two must not be the same
        // value in the type system.
        let unchanged = MailboxPatch::default().signature_html;
        let cleared = Some(None::<String>);
        assert_ne!(unchanged, cleared);
    }

    #[test]
    fn the_eight_probe_stages_are_numbered_in_order_and_uniquely() {
        let numbers: Vec<i16> = ProbeStage::ALL.iter().map(|s| s.number()).collect();
        assert_eq!(numbers, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        for stage in ProbeStage::ALL {
            assert!(!stage.failure_meaning().is_empty());
        }
    }

    #[test]
    fn the_blocked_port_diagnosis_lives_on_the_tcp_stage_and_nowhere_else() {
        // A VPS blocking outbound 587 is invisible at every other stage; the
        // whole point of eight rows is that this sentence has somewhere to go.
        assert!(ProbeStage::TcpConnect.failure_meaning().contains("587"));
        assert!(!ProbeStage::ImapAuth.failure_meaning().contains("587"));
    }

    #[test]
    fn credential_purposes_match_the_column_check_constraint() {
        assert_eq!(CredentialPurpose::ImapPassword.as_str(), "imap_password");
        assert_eq!(
            CredentialPurpose::OauthRefreshToken.as_str(),
            "oauth_refresh_token"
        );
    }
}
