//! Notification channels, per-user policies, and the delivery log.
//!
//! Three tables from `0125_notification.sql`, and one rule that ties them
//! together: **nothing is ever dropped silently**. Every decision the
//! notification path makes — sent, failed, held for quiet hours, rolled into a
//! digest, deduplicated — is a `notification_delivery` row with a status naming
//! which of those happened. "A paused campaign nobody heard about" is then a
//! query, not a mystery.
//!
//! # Where quiet hours live
//!
//! `notification_policy` is the **home** for quiet hours, and
//! `user_notification_preference` defers to it (see
//! [`effective_policy`]). Both tables carry `quiet_hours_start`/`_end`, which
//! is one fact in two places; the resolution is that a `notification_policy`
//! row wins outright for the workspace it names, and the per-user preference is
//! consulted only when that workspace has no policy row for the user. That
//! keeps the per-workspace setting authoritative — an agency muting one client
//! workspace at night must not mute the other — while leaving the instance-wide
//! preference meaningful for anyone who has never opened the workspace setting.
//!
//! # Credentials
//!
//! `notification_channel` holds an optional envelope-encrypted credential: a
//! webhook signing secret. The AAD is fixed by
//! `crate::crypto::rotate::ENCRYPTED_COLUMNS`, which already names this table,
//! so a key rotation walks these rows without anything further being written.
//! Instance-level channels (`workspace_id is null`) use the nil uuid as the AAD
//! owner, matching that registry's `INSTANCE_OWNER`.

use chrono::{DateTime, NaiveTime, Utc};
use serde_json::Value as JsonValue;
use sqlx::PgConnection;
use tp_domain::ids::{IncidentId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;
use crate::crypto::dek::{FieldSpec, NOTIFICATION_CREDENTIAL};
use crate::crypto::envelope::{Aad, Envelope};
use crate::crypto::master::Keyring;

/// The HKDF label for `notification_channel.credential_ciphertext`.
///
/// Re-exported from the shared registry rather than redeclared: a second
/// `FieldSpec` with the same string would still be a second decision about a
/// label that must never change.
pub const CHANNEL_CREDENTIAL: FieldSpec = NOTIFICATION_CREDENTIAL;

/// Severity names, weakest first. The order is the one the `check` constraints
/// in `0125_notification.sql` allow, and it is what `min_severity` compares on.
pub const SEVERITY_ORDER: [&str; 3] = ["info", "warning", "critical"];

/// The AAD for one channel's credential.
///
/// `workspace_id` is nullable on this table — NULL means an instance-level
/// channel — and the nil uuid stands in for the owner there, exactly as
/// `crate::crypto::rotate` does when it walks the same column.
#[must_use]
pub fn credential_aad(workspace: Option<WorkspaceId>, channel: Uuid) -> Aad {
    let owner = workspace.map_or_else(Uuid::nil, |id| id.as_uuid());
    Aad::for_row(owner, "notification_channel", "credential", channel)
}

// ── Channels ────────────────────────────────────────────────────────────────

/// One row of `notification_channel`, without its credential.
///
/// The ciphertext is deliberately absent: a row struct that carries it is a row
/// struct that ends up in a log line. [`channel_credential`] opens it on
/// demand, for the one caller that has to.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NotificationChannelRow {
    /// Primary key.
    pub id: Uuid,
    /// The owning workspace, or `None` for an instance-level channel.
    pub workspace_id: Option<Uuid>,
    /// `in_app`, `email`, `webhook`, `slack`, `teams`, `web_push` or
    /// `prometheus`. The schema allows all seven; which ones this build can
    /// actually deliver to is the service's statement, not the table's.
    pub kind: String,
    /// Operator-facing name.
    pub name: String,
    /// Whether deliveries are attempted.
    pub enabled: bool,
    /// The weakest severity this channel accepts.
    pub min_severity: String,
    /// Non-secret configuration: recipient addresses, a webhook URL.
    pub config: JsonValue,
    /// Whether a credential is stored, without revealing it.
    pub has_credential: bool,
    /// Last successful delivery.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Last failed delivery.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Consecutive failures; any success resets it.
    pub consecutive_failures: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last edited.
    pub updated_at: DateTime<Utc>,
}

/// The column list every channel read shares.
///
/// A macro rather than a `const` so it composes with `concat!` into a `&'static
/// str`: `sqlx` 0.9 accepts only literal SQL, and building a statement with
/// `format!` would mean reaching for `AssertSqlSafe` on a string that has no
/// business being dynamic.
macro_rules! channel_columns {
    () => {
        "id, workspace_id, kind, name, enabled, min_severity, config, \
         (credential_ciphertext is not null) as has_credential, \
         last_success_at, last_failure_at, consecutive_failures, created_at, updated_at"
    };
}

/// A channel on its way in.
#[derive(Debug, Clone)]
pub struct NewChannel {
    /// Minted by the caller so the id exists before the row does.
    pub id: Uuid,
    /// `email` or `webhook` in this build.
    pub kind: String,
    /// Operator-facing name, 1–120 characters.
    pub name: String,
    /// Whether it is armed.
    pub enabled: bool,
    /// The weakest severity it accepts.
    pub min_severity: String,
    /// Non-secret configuration.
    pub config: JsonValue,
    /// The signing secret, when one was supplied.
    pub credential: Option<String>,
}

/// The mutable half of a channel.
#[derive(Debug, Clone, Default)]
pub struct ChannelPatch {
    /// A new name.
    pub name: Option<String>,
    /// Arm or disarm.
    pub enabled: Option<bool>,
    /// A new severity floor.
    pub min_severity: Option<String>,
    /// A replacement configuration document.
    pub config: Option<JsonValue>,
    /// `Some(Some(secret))` replaces the credential; `Some(None)` clears it;
    /// `None` leaves it alone. Three states, because "the client sent no
    /// secret" and "the client asked for the secret to be removed" are
    /// different requests and collapsing them loses one.
    #[allow(
        clippy::option_option,
        reason = "three states: absent, cleared, replaced. A named enum would be \
                  clearer in isolation and would have to be matched identically at \
                  every call site; the nesting is the smallest honest encoding of a \
                  PATCH field that can be omitted or nulled."
    )]
    pub credential: Option<Option<String>>,
}

/// A page of channels, newest first, keyed on `(created_at, id)`.
///
/// Instance-level rows (`workspace_id is null`) are visible to every workspace
/// — they are the operator's own routing, and the RLS policy on this table says
/// the same thing — so the predicate admits them alongside the tenant's own.
pub async fn list_channels(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<NotificationChannelRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        channel_columns!(),
        " from notification_channel \
          where (workspace_id = $1 or workspace_id is null) \
            and ($2::timestamptz is null or (created_at, id) < ($2, $3)) \
          order by created_at desc, id desc limit $4"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    let rows = sqlx::query_as::<_, NotificationChannelRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// One channel by id, within this workspace or instance-level.
pub async fn channel(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<NotificationChannelRow, DbError> {
    const SQL: &str = concat!(
        "select ",
        channel_columns!(),
        " from notification_channel \
          where id = $2 and (workspace_id = $1 or workspace_id is null)"
    );
    sqlx::query_as::<_, NotificationChannelRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound {
            entity: "notification_channel",
        })
}

/// Every enabled channel that accepts `severity`, for one workspace.
///
/// Instance-level channels are included: an operator who routes every
/// workspace's criticals to one webhook configured them once, at the instance,
/// and a per-tenant copy would be a second place to forget.
pub async fn deliverable_channels(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    severity: &str,
) -> Result<Vec<NotificationChannelRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        channel_columns!(),
        " from notification_channel \
          where enabled and (workspace_id = $1 or workspace_id is null) \
            and array_position(array['info','warning','critical'], min_severity) \
             <= array_position(array['info','warning','critical'], $2) \
          order by workspace_id nulls last, created_at"
    );
    // The ladder is compared by position in a literal array rather than by
    // text: 'critical' sorts before 'warning' alphabetically, which is the
    // opposite of what a severity floor means. The schema has no enum type to
    // borrow an ordering from.
    let rows = sqlx::query_as::<_, NotificationChannelRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(severity)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// Insert a channel, sealing its credential when one was supplied.
pub async fn insert_channel(
    conn: &mut PgConnection,
    keyring: Option<&Keyring>,
    workspace: WorkspaceId,
    new: &NewChannel,
) -> Result<NotificationChannelRow, DbError> {
    const SQL: &str = concat!(
        "insert into notification_channel \
             (id, workspace_id, kind, name, enabled, min_severity, config, \
              credential_ciphertext, credential_nonce, credential_key_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         returning ",
        channel_columns!(),
        ""
    );
    let sealed = seal_credential(keyring, Some(workspace), new.id, new.credential.as_deref())?;
    let (ciphertext, nonce, key_id) = split_envelope(sealed.as_ref());

    sqlx::query_as::<_, NotificationChannelRow>(SQL)
        .bind(new.id)
        .bind(workspace.as_uuid())
        .bind(&new.kind)
        .bind(&new.name)
        .bind(new.enabled)
        .bind(&new.min_severity)
        .bind(&new.config)
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_id)
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// Update the mutable half of a channel.
///
/// Instance-level channels are **not** editable through a workspace-scoped
/// call: `workspace_id = $1` is the predicate, so a tenant cannot rewrite the
/// operator's routing by guessing an id.
pub async fn update_channel(
    conn: &mut PgConnection,
    keyring: Option<&Keyring>,
    workspace: WorkspaceId,
    id: Uuid,
    patch: &ChannelPatch,
) -> Result<NotificationChannelRow, DbError> {
    const SQL: &str = concat!(
        "update notification_channel set \
             name         = coalesce($3, name), \
             enabled      = coalesce($4, enabled), \
             min_severity = coalesce($5, min_severity), \
             config       = coalesce($6, config), \
             credential_ciphertext = case when $7 then $8 else credential_ciphertext end, \
             credential_nonce      = case when $7 then $9 else credential_nonce end, \
             credential_key_id     = case when $7 then $10 else credential_key_id end, \
             updated_at   = now() \
          where id = $2 and workspace_id = $1 \
         returning ",
        channel_columns!(),
        ""
    );
    // Three states for the credential, spelled out rather than folded into one
    // nullable: `touch = false` leaves the stored ciphertext alone, which is
    // what a PATCH that never mentions the secret must do.
    let (touch, sealed) = match &patch.credential {
        None => (false, None),
        Some(None) => (true, None),
        Some(Some(secret)) => (
            true,
            seal_credential(keyring, Some(workspace), id, Some(secret.as_str()))?,
        ),
    };
    let (ciphertext, nonce, key_id) = split_envelope(sealed.as_ref());

    sqlx::query_as::<_, NotificationChannelRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id)
        .bind(patch.name.as_deref())
        .bind(patch.enabled)
        .bind(patch.min_severity.as_deref())
        .bind(patch.config.as_ref())
        .bind(touch)
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound {
            entity: "notification_channel",
        })
}

/// Delete a workspace's own channel. Instance-level rows are out of reach.
pub async fn delete_channel(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<bool, DbError> {
    let result =
        sqlx::query("delete from notification_channel where workspace_id = $1 and id = $2")
            .bind(workspace.as_uuid())
            .bind(id)
            .execute(conn)
            .await?;
    Ok(result.rows_affected() > 0)
}

/// Open one channel's credential.
///
/// `Ok(None)` means the channel has none — a plain webhook with no signing
/// secret is a supported configuration, so this is not an error.
pub async fn channel_credential(
    conn: &mut PgConnection,
    keyring: &Keyring,
    workspace: Option<WorkspaceId>,
    id: Uuid,
) -> Result<Option<String>, DbError> {
    let row: Option<(Option<Vec<u8>>, Option<Vec<u8>>, Option<String>)> = sqlx::query_as(
        "select credential_ciphertext, credential_nonce, credential_key_id \
           from notification_channel where id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;

    let Some((Some(ciphertext), Some(nonce_bytes), Some(key_id))) = row else {
        return Ok(None);
    };
    let nonce: [u8; 24] = nonce_bytes.as_slice().try_into().map_err(|_| {
        DbError::Crypto("the stored notification credential nonce is not 24 bytes".to_owned())
    })?;
    let envelope = Envelope {
        ciphertext,
        nonce,
        key_id,
        alg: crate::crypto::envelope::ALG,
    };
    let plaintext = envelope
        .open(keyring, CHANNEL_CREDENTIAL, &credential_aad(workspace, id))
        .map_err(|error| DbError::Crypto(error.to_string()))?;
    let text = String::from_utf8(plaintext.to_vec()).map_err(|_| {
        DbError::Crypto("the stored notification credential is not UTF-8".to_owned())
    })?;
    Ok(Some(text))
}

/// Record how a delivery to this channel went.
///
/// A success resets `consecutive_failures`, which is what makes the counter
/// mean "how broken is it right now" rather than "how often has it ever
/// failed".
pub async fn record_channel_attempt(
    conn: &mut PgConnection,
    id: Uuid,
    succeeded: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update notification_channel set \
             last_success_at = case when $2 then $3 else last_success_at end, \
             last_failure_at = case when $2 then last_failure_at else $3 end, \
             consecutive_failures = case when $2 then 0 else consecutive_failures + 1 end, \
             updated_at = now() \
          where id = $1",
    )
    .bind(id)
    .bind(succeeded)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Seal a credential, or produce nothing when there is none to seal.
fn seal_credential(
    keyring: Option<&Keyring>,
    workspace: Option<WorkspaceId>,
    channel: Uuid,
    secret: Option<&str>,
) -> Result<Option<Envelope>, DbError> {
    let Some(secret) = secret else {
        return Ok(None);
    };
    let keyring = keyring.ok_or_else(|| {
        DbError::Crypto(
            "this instance has no encryption keyring, so a notification credential cannot be \
             stored"
                .to_owned(),
        )
    })?;
    Envelope::seal(
        keyring,
        CHANNEL_CREDENTIAL,
        &credential_aad(workspace, channel),
        secret.as_bytes(),
    )
    .map(Some)
    .map_err(|error| DbError::Crypto(error.to_string()))
}

/// The three bind values an envelope becomes, or three NULLs.
fn split_envelope(envelope: Option<&Envelope>) -> (Option<&[u8]>, Option<&[u8]>, Option<&str>) {
    match envelope {
        Some(sealed) => (
            Some(sealed.ciphertext.as_slice()),
            Some(sealed.nonce.as_slice()),
            Some(sealed.key_id.as_str()),
        ),
        None => (None, None, None),
    }
}

// ── Policies ────────────────────────────────────────────────────────────────

/// One row of `notification_policy` — a user's routing for one workspace.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NotificationPolicyRow {
    /// Whose policy.
    pub user_id: Uuid,
    /// For which workspace.
    pub workspace_id: Uuid,
    /// The weakest severity that reaches this person at all.
    pub min_severity: String,
    /// Start of the nightly hold, in `quiet_hours_tz`.
    pub quiet_hours_start: Option<NaiveTime>,
    /// End of it.
    pub quiet_hours_end: Option<NaiveTime>,
    /// The IANA zone the two wall-clock times are read in.
    pub quiet_hours_tz: String,
    /// `off`, `hourly` or `daily`.
    pub digest_cadence: String,
    /// When a daily digest goes out, in `quiet_hours_tz`.
    pub digest_send_at: NaiveTime,
    /// Which channel kinds this person wants.
    pub channels_enabled: Vec<String>,
    /// Last edited.
    pub updated_at: DateTime<Utc>,
}

/// Every column a policy read returns. See [`channel_columns`] for why this is
/// a macro.
macro_rules! policy_columns {
    () => {
        "user_id, workspace_id, min_severity, quiet_hours_start, quiet_hours_end, \
         quiet_hours_tz, digest_cadence, digest_send_at, channels_enabled, updated_at"
    };
}

/// The mutable half of a policy. Every field is optional; a `PATCH` that names
/// nothing is a no-op rather than a reset to defaults.
#[derive(Debug, Clone, Default)]
pub struct PolicyPatch {
    /// A new severity floor.
    pub min_severity: Option<String>,
    /// `Some(Some(..))` sets the window, `Some(None)` clears it, `None` leaves
    /// it. Both ends move together — the table's `check` requires it.
    #[allow(
        clippy::option_option,
        reason = "three states: absent, cleared, set. Collapsing them would make \
                  `PATCH {}` silently clear a quiet-hours window nobody asked to \
                  change."
    )]
    pub quiet_hours: Option<Option<(NaiveTime, NaiveTime)>>,
    /// A new IANA zone for the window.
    pub quiet_hours_tz: Option<String>,
    /// `off`, `hourly` or `daily`.
    pub digest_cadence: Option<String>,
    /// When the daily digest goes out.
    pub digest_send_at: Option<NaiveTime>,
    /// Which channel kinds to use.
    pub channels_enabled: Option<Vec<String>>,
}

/// The policy row for one user in one workspace, when there is one.
pub async fn policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
) -> Result<Option<NotificationPolicyRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        policy_columns!(),
        " from notification_policy \
          where workspace_id = $1 and user_id = $2"
    );
    let row = sqlx::query_as::<_, NotificationPolicyRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(user.as_uuid())
        .fetch_optional(conn)
        .await?;
    Ok(row)
}

/// The instance-wide per-user quiet hours, from `user_notification_preference`.
///
/// This is the **fallback**, not the home: it is read only when the user has no
/// `notification_policy` row for the workspace in question. See the module
/// header for why that direction and not the other.
pub async fn preference_quiet_hours(
    conn: &mut PgConnection,
    user: UserId,
) -> Result<Option<(NaiveTime, NaiveTime)>, DbError> {
    // outhey:cross-tenant-ok per-user: `user_notification_preference` is
    // keyed to `app_user` and has no workspace column at all; its RLS policy
    // admits only `user_id = tp_current_user()` or the system role.
    let row: Option<(Option<NaiveTime>, Option<NaiveTime>)> = sqlx::query_as(
        "select quiet_hours_start, quiet_hours_end from user_notification_preference \
          where user_id = $1",
    )
    .bind(user.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some((Some(start), Some(end))) => Some((start, end)),
        _ => None,
    })
}

/// Create or update one user's policy for one workspace.
///
/// An upsert rather than a create-then-patch pair: the primary key is
/// `(user_id, workspace_id)` and the row is settings, not an entity, so "there
/// was no row" and "the row held defaults" must behave identically.
pub async fn upsert_policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
    patch: &PolicyPatch,
) -> Result<NotificationPolicyRow, DbError> {
    const SQL: &str = concat!(
        "insert into notification_policy \
             (user_id, workspace_id, min_severity, quiet_hours_start, quiet_hours_end, \
              quiet_hours_tz, digest_cadence, digest_send_at, channels_enabled, updated_at) \
         values ($2, $1, coalesce($3, 'warning'), $4, $5, coalesce($6, 'UTC'), \
                 coalesce($7, 'daily'), coalesce($8, time '08:00'), \
                 coalesce($9, '{{in_app,email}}'::text[]), now()) \
         on conflict (user_id, workspace_id) do update set \
             min_severity      = coalesce($3, notification_policy.min_severity), \
             quiet_hours_start = case when $10 then null \
                                      else coalesce($4, notification_policy.quiet_hours_start) end, \
             quiet_hours_end   = case when $10 then null \
                                      else coalesce($5, notification_policy.quiet_hours_end) end, \
             quiet_hours_tz    = coalesce($6, notification_policy.quiet_hours_tz), \
             digest_cadence    = coalesce($7, notification_policy.digest_cadence), \
             digest_send_at    = coalesce($8, notification_policy.digest_send_at), \
             channels_enabled  = coalesce($9, notification_policy.channels_enabled), \
             updated_at        = now() \
         returning ",
        policy_columns!(),
        ""
    );
    let (clear_quiet_hours, start, end) = match patch.quiet_hours {
        None => (false, None, None),
        Some(None) => (true, None, None),
        Some(Some((start, end))) => (false, Some(start), Some(end)),
    };

    sqlx::query_as::<_, NotificationPolicyRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(user.as_uuid())
        .bind(patch.min_severity.as_deref())
        .bind(start)
        .bind(end)
        .bind(patch.quiet_hours_tz.as_deref())
        .bind(patch.digest_cadence.as_deref())
        .bind(patch.digest_send_at)
        .bind(patch.channels_enabled.as_deref())
        .bind(clear_quiet_hours)
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// Every member of a workspace who should be told about `severity`, with their
/// policy where they have one.
///
/// A member with no policy row is still a recipient: the schema's defaults
/// (`warning`, `{in_app,email}`) are what "has not configured this" means, and
/// silently excluding them would make the product quieter the less it was
/// configured — exactly backwards.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PolicyRecipientRow {
    /// The member.
    pub user_id: Uuid,
    /// Their email address, for the email channel.
    pub email: String,
    /// Their display name.
    pub name: String,
    /// The account timezone, used when no policy names one.
    pub timezone: String,
    /// The policy, when a row exists.
    pub min_severity: Option<String>,
    /// Start of the nightly hold.
    pub quiet_hours_start: Option<NaiveTime>,
    /// End of it.
    pub quiet_hours_end: Option<NaiveTime>,
    /// The zone the window is read in.
    pub quiet_hours_tz: Option<String>,
    /// `off`, `hourly` or `daily`.
    pub digest_cadence: Option<String>,
    /// When a daily digest goes out.
    pub digest_send_at: Option<NaiveTime>,
    /// Which channel kinds they want.
    pub channels_enabled: Option<Vec<String>>,
    /// The instance-wide fallback window, from `user_notification_preference`.
    pub fallback_quiet_hours_start: Option<NaiveTime>,
    /// The other end of it.
    pub fallback_quiet_hours_end: Option<NaiveTime>,
}

/// Every live member of a workspace, joined to their policy and their fallback.
///
/// One query rather than N+1: a workspace with 200 members would otherwise cost
/// 400 round trips per incident.
pub async fn recipients(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<PolicyRecipientRow>, DbError> {
    let rows = sqlx::query_as::<_, PolicyRecipientRow>(
        "select m.user_id, u.email, u.name, u.timezone, \
                p.min_severity, p.quiet_hours_start, p.quiet_hours_end, p.quiet_hours_tz, \
                p.digest_cadence, p.digest_send_at, p.channels_enabled, \
                f.quiet_hours_start as fallback_quiet_hours_start, \
                f.quiet_hours_end   as fallback_quiet_hours_end \
           from member m \
           join app_user u on u.id = m.user_id \
           left join notification_policy p \
                  on p.user_id = m.user_id and p.workspace_id = m.workspace_id \
           left join user_notification_preference f on f.user_id = m.user_id \
          where m.workspace_id = $1 and m.removed_at is null and m.status = 'active' \
            and u.deleted_at is null and u.status = 'active' \
          order by u.email",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

// ── The delivery log ────────────────────────────────────────────────────────

/// One row of `notification_delivery`.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct NotificationDeliveryRow {
    /// Primary key.
    pub id: Uuid,
    /// The workspace this was about.
    pub workspace_id: Option<Uuid>,
    /// Which channel carried it, when a channel did.
    pub channel_id: Option<Uuid>,
    /// Which person it was for, when it was for a person.
    pub user_id: Option<Uuid>,
    /// The incident that produced it, when one did.
    pub incident_id: Option<Uuid>,
    /// The channel kind, or `in_app`/`digest`.
    pub kind: String,
    /// The one-line summary. Also the email subject.
    pub subject: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// `queued`, `sent`, `failed`, `suppressed_quiet_hours`,
    /// `suppressed_digest` or `suppressed_duplicate`.
    pub status: String,
    /// When the attempt was made — or, for a suppression, when the decision to
    /// hold it was taken.
    pub attempted_at: DateTime<Utc>,
    /// When it actually reached the recipient. On a held row this is when a
    /// digest finally carried it, which is what makes "held and never sent"
    /// distinguishable from "held, then sent at 08:00".
    pub delivered_at: Option<DateTime<Utc>>,
    /// The failure, structured.
    pub error: Option<JsonValue>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

/// Every column a delivery read returns. See [`channel_columns`] for why this
/// is a macro.
macro_rules! delivery_columns {
    () => {
        "id, workspace_id, channel_id, user_id, incident_id, kind, subject, severity, status, \
         attempted_at, delivered_at, error, created_at"
    };
}

/// A delivery on its way into the log.
#[derive(Debug, Clone)]
pub struct NewDelivery {
    /// Minted by the caller.
    pub id: Uuid,
    /// Which channel, when a channel carried it.
    pub channel_id: Option<Uuid>,
    /// Which person, when it was for a person.
    pub user_id: Option<UserId>,
    /// The incident behind it.
    pub incident_id: Option<IncidentId>,
    /// The channel kind, or `in_app`/`digest`.
    pub kind: String,
    /// The one-line summary.
    pub subject: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// The outcome.
    pub status: String,
    /// When the decision was taken.
    pub attempted_at: DateTime<Utc>,
    /// When it landed, when it did.
    pub delivered_at: Option<DateTime<Utc>>,
    /// The failure, structured.
    pub error: Option<JsonValue>,
}

/// Write one delivery row.
pub async fn insert_delivery(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    new: &NewDelivery,
) -> Result<NotificationDeliveryRow, DbError> {
    const SQL: &str = concat!(
        "insert into notification_delivery \
             (id, workspace_id, channel_id, user_id, incident_id, kind, subject, severity, \
              status, attempted_at, delivered_at, error) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         returning ",
        delivery_columns!(),
        ""
    );
    sqlx::query_as::<_, NotificationDeliveryRow>(SQL)
        .bind(new.id)
        .bind(workspace.as_uuid())
        .bind(new.channel_id)
        .bind(new.user_id.map(|id| id.as_uuid()))
        .bind(new.incident_id.map(|id| id.as_uuid()))
        .bind(&new.kind)
        .bind(&new.subject)
        .bind(&new.severity)
        .bind(&new.status)
        .bind(new.attempted_at)
        .bind(new.delivered_at)
        .bind(new.error.as_ref())
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// What a caller may narrow the delivery log by.
#[derive(Debug, Clone, Default)]
pub struct DeliveryFilter {
    /// One status.
    pub status: Option<String>,
    /// One channel kind.
    pub kind: Option<String>,
    /// Only deliveries about one incident.
    pub incident_id: Option<IncidentId>,
    /// Only deliveries addressed to one person.
    pub user_id: Option<UserId>,
}

/// A page of the delivery log, newest first, keyed on `(created_at, id)`.
pub async fn list_deliveries(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &DeliveryFilter,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<NotificationDeliveryRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        delivery_columns!(),
        " from notification_delivery \
          where workspace_id = $1 \
            and ($2::text is null or status = $2) \
            and ($3::text is null or kind = $3) \
            and ($4::uuid is null or incident_id = $4) \
            and ($5::uuid is null or user_id = $5) \
            and ($6::timestamptz is null or (created_at, id) < ($6, $7)) \
          order by created_at desc, id desc limit $8"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    let rows = sqlx::query_as::<_, NotificationDeliveryRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(filter.status.as_deref())
        .bind(filter.kind.as_deref())
        .bind(filter.incident_id.map(|id| id.as_uuid()))
        .bind(filter.user_id.map(|id| id.as_uuid()))
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// One delivery by id.
pub async fn delivery(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<NotificationDeliveryRow, DbError> {
    const SQL: &str = concat!(
        "select ",
        delivery_columns!(),
        " from notification_delivery \
          where workspace_id = $1 and id = $2"
    );
    sqlx::query_as::<_, NotificationDeliveryRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound {
            entity: "notification_delivery",
        })
}

/// Record the outcome of an attempt on an existing row.
pub async fn finish_delivery(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    delivered_at: Option<DateTime<Utc>>,
    error: Option<&JsonValue>,
) -> Result<(), DbError> {
    sqlx::query(
        "update notification_delivery set status = $2, delivered_at = $3, error = $4 where id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(delivered_at)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether an equivalent notification already went out inside `window`.
///
/// The duplicate guard: a rule that fires every five minutes on the same
/// incident must not produce twelve emails an hour. The comparison is on
/// `(incident_id, user_id, kind)` because that is the tuple a recipient
/// experiences as "the same message again".
pub async fn recently_notified(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    incident: Option<IncidentId>,
    user: Option<UserId>,
    kind: &str,
    since: DateTime<Utc>,
) -> Result<bool, DbError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "select 1::bigint from notification_delivery \
          where workspace_id = $1 \
            and incident_id is not distinct from $2 \
            and user_id is not distinct from $3 \
            and kind = $4 and created_at >= $5 \
            and status in ('queued','sent','suppressed_quiet_hours','suppressed_digest') \
          limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(incident.map(|id| id.as_uuid()))
    .bind(user.map(|id| id.as_uuid()))
    .bind(kind)
    .bind(since)
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}

// ── The digest ──────────────────────────────────────────────────────────────

/// One workspace/user pair with notifications still owed to it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PendingDigestRow {
    /// Whose backlog.
    pub workspace_id: Uuid,
    /// Which person.
    pub user_id: Uuid,
    /// How many items are waiting.
    pub held: i64,
    /// The oldest item's timestamp — how late the digest already is.
    pub oldest_at: DateTime<Utc>,
    /// The strongest severity in the backlog, so a `critical` held by a
    /// misconfigured quiet-hours window is visible in the tick's report.
    pub max_severity: String,
}

/// Every (workspace, user) with held notifications not yet carried by a digest.
///
/// "Held" is precisely: status `suppressed_quiet_hours` or `suppressed_digest`,
/// and `delivered_at is null`. Setting `delivered_at` is how a digest marks an
/// item carried without erasing the fact that it was held — the alternative,
/// rewriting the status to `sent`, would destroy the only evidence that quiet
/// hours ever applied.
pub async fn pending_digests(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<PendingDigestRow>, DbError> {
    // outhey:cross-tenant-ok scheduler: the digest tick is instance-wide
    // housekeeping. It returns each row's own `workspace_id`, and the delivery
    // that follows re-enters through a scope built for that workspace.
    let rows = sqlx::query_as::<_, PendingDigestRow>(
        // `max(severity)` would rank alphabetically — 'warning' above
        // 'critical' — so the rank is taken through the ladder array and mapped
        // back. Getting this wrong would report a held `critical` as a
        // `warning`, which is the one direction that matters.
        "select workspace_id, user_id, count(*) as held, min(attempted_at) as oldest_at, \
                (array['info','warning','critical'])[ \
                    max(array_position(array['info','warning','critical'], severity))] \
                  as max_severity \
           from notification_delivery \
          where status in ('suppressed_quiet_hours','suppressed_digest') \
            and delivered_at is null and workspace_id is not null and user_id is not null \
          group by workspace_id, user_id \
          order by min(attempted_at) limit $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

/// The held items for one (workspace, user), oldest first.
pub async fn held_for(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
    limit: i64,
) -> Result<Vec<NotificationDeliveryRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        delivery_columns!(),
        " from notification_delivery \
          where workspace_id = $1 and user_id = $2 \
            and status in ('suppressed_quiet_hours','suppressed_digest') \
            and delivered_at is null \
          order by attempted_at limit $3"
    );
    let rows = sqlx::query_as::<_, NotificationDeliveryRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(user.as_uuid())
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// Mark held items as carried by a digest at `at`.
///
/// The status stays `suppressed_*`: it is the true account of what happened to
/// that individual notification. `delivered_at` is what changes.
pub async fn mark_carried(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[Uuid],
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    if ids.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "update notification_delivery set delivered_at = $3 \
          where workspace_id = $1 and id = any($2) and delivered_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(ids)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn the_severity_ladder_matches_the_schemas_check_constraint() {
        // `0125_notification.sql` allows exactly these three, in this order of
        // strength. A fourth added here without a migration would make
        // `min_severity` comparisons silently wrong rather than fail.
        assert_eq!(SEVERITY_ORDER, ["info", "warning", "critical"]);
    }

    #[test]
    fn an_instance_level_channel_gets_the_nil_owner_in_its_aad() {
        // `crate::crypto::rotate::INSTANCE_OWNER` is the nil uuid for exactly
        // this table, because `workspace_id` is nullable here and nowhere else.
        // A mismatch between the two would make a rotated row un-openable.
        let id = Uuid::now_v7();
        let instance = credential_aad(None, id);
        let expected = Aad::for_row(Uuid::nil(), "notification_channel", "credential", id);
        assert_eq!(instance.as_bytes(), expected.as_bytes());
    }

    #[test]
    fn a_workspace_channels_aad_is_bound_to_its_workspace() {
        // Two channels with the same id in different workspaces must not open
        // each other's credential. They cannot share an id in practice; the
        // AAD is what makes that a cryptographic fact rather than a convention.
        let id = Uuid::now_v7();
        let one = credential_aad(Some(WorkspaceId::new()), id);
        let two = credential_aad(Some(WorkspaceId::new()), id);
        assert_ne!(one.as_bytes(), two.as_bytes());
    }

    #[test]
    fn a_patch_distinguishes_absent_from_cleared() {
        // The bug this shape prevents: a PATCH that does not mention the
        // credential must not delete it, and one that sends `null` must.
        let untouched = ChannelPatch::default();
        assert!(untouched.credential.is_none());
        let cleared = ChannelPatch {
            credential: Some(None),
            ..ChannelPatch::default()
        };
        assert!(matches!(cleared.credential, Some(None)));
    }

    #[test]
    fn splitting_no_envelope_yields_three_nulls() {
        let (ciphertext, nonce, key_id) = split_envelope(None);
        assert!(ciphertext.is_none() && nonce.is_none() && key_id.is_none());
    }

    #[test]
    fn sealing_without_a_keyring_refuses_rather_than_storing_plaintext() {
        let error = seal_credential(
            None,
            Some(WorkspaceId::new()),
            Uuid::now_v7(),
            Some("s3cret"),
        )
        .expect_err("a credential must never be stored without a keyring");
        assert!(matches!(error, DbError::Crypto(_)));
    }

    #[test]
    fn sealing_nothing_is_not_an_error_even_without_a_keyring() {
        // A webhook channel with no signing secret is a supported
        // configuration, and it must not require a keyring to create.
        let sealed = seal_credential(None, Some(WorkspaceId::new()), Uuid::now_v7(), None)
            .expect("no credential, nothing to seal");
        assert!(sealed.is_none());
    }
}
