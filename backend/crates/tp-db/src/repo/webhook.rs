//! Queries and row structs for the `webhook` aggregate: endpoints, their
//! subscriptions, their signing secrets, every delivery attempt, and the
//! dead-letter queue.
//!
//! # Where the tenancy boundary is
//!
//! `webhook` carries `workspace_id` and its RLS policy keys on it.
//! `webhook_subscription` and `webhook_secret` carry no tenant column of their
//! own by design — their policies are an `EXISTS` over the parent, so the
//! parent's policy applies inside the sub-query. That means **every** function
//! here still takes a [`WorkspaceId`] and still names `workspace_id = $1` on
//! the parent, per the rule in [`crate::repo`]: a child read that joins the
//! parent is filtered twice, once by the predicate and once by the policy.
//!
//! The background worker reaches these tables through
//! `WorkspaceScope::system_for(workspace)`, not `WorkspaceScope::system()` —
//! `webhook_tenant` does not mention `tp_is_system()`, so a scope with no
//! workspace sees no endpoints at all.
//!
//! # The signing secret
//!
//! `webhook_secret.ciphertext` holds a 256-bit secret sealed with the same
//! envelope every other credential uses ([`crate::crypto::envelope`]), under the
//! label in [`SIGNING_SECRET`]. `hint` is the last four characters of the
//! plaintext so an operator can tell two secrets apart without either being
//! readable.
//!
//! A rotation does **not** delete the old row: it stamps `valid_until` on it, so
//! [`signing_secrets`] returns both for the length of the grace window and the
//! delivery signs with both. design-api.md §5.4.
//!
//! # Attempts are rows, not a counter
//!
//! [`record_attempt`] writes one `webhook_delivery` row per attempt with the
//! response status, the response body (truncated) and the latency. An operator
//! debugging "the webhook never arrived" needs the 401 and the body that came
//! with it; a boolean `delivered` column answers nothing.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{CampaignId, EventId, UserId, WebhookDeliveryId, WebhookId, WorkspaceId};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::dek::FieldSpec;
use crate::crypto::envelope::{Aad, Envelope};
use crate::crypto::master::Keyring;
use crate::error::DbError;

/// The HKDF label for `webhook_secret.ciphertext`.
///
/// Chosen once and never changed: changing it orphans every stored secret.
///
/// Registered in [`crate::crypto::rotate::ENCRYPTED_COLUMNS`], so a master-key
/// rotation rewraps these rows. It is the one entry there whose tenant comes
/// from a parent table: `webhook_secret` carries no `workspace_id`, so the
/// registry reads the owner back through `webhook` to rebuild the AAD.
pub const SIGNING_SECRET: FieldSpec = FieldSpec::per_row("webhook-signing-secret");

pub const DESTINATION: FieldSpec = FieldSpec::per_row("webhook-destination");

/// Characters of the plaintext kept as a display hint.
pub const HINT_LEN: usize = 4;

/// The longest request or response body kept on a delivery row, in bytes.
///
/// design-api.md §5.5: full request and response, truncated to 8 KiB.
pub const BODY_SNIPPET_BYTES: usize = 8 * 1024;

// ── Endpoints ───────────────────────────────────────────────────────────────

/// One configured endpoint.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebhookRow {
    /// Primary key.
    pub id: WebhookId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Where deliveries are `POST`ed. Re-validated against the egress guard on
    /// every attempt, never trusted because it passed validation at creation.
    pub url: String,
    /// Operator-visible note.
    pub description: Option<String>,
    /// When set, only events correlated with this campaign are delivered.
    pub campaign_id: Option<CampaignId>,
    /// The `all_events` wildcard: every catalogue kind, including custom
    /// labels created after this endpoint was.
    pub subscribe_all: bool,
    /// Deliveries are attempted only while this is true.
    pub enabled: bool,
    /// Attempts after the first before the delivery is dead-lettered.
    pub max_retries: i16,
    /// How many deliveries for *different* resources may be in flight.
    pub concurrency: i16,
    /// Response timeout.
    pub timeout_ms: i32,
    /// Connect timeout.
    pub connect_timeout_ms: i32,
    /// Non-secret custom headers, at most ten keys.
    pub custom_headers: serde_json::Value,
    /// The encrypted `Authorization` header, when one is configured.
    pub auth_header_ciphertext: Option<Vec<u8>>,
    /// Its nonce.
    pub auth_header_nonce: Option<Vec<u8>>,
    /// Its key version.
    pub auth_header_key_id: Option<String>,
    pub destination_ciphertext: Option<Vec<u8>>,
    pub destination_nonce: Option<Vec<u8>>,
    pub destination_key_id: Option<String>,
    /// Consecutive failed deliveries. Reset by any success.
    pub consecutive_failures: i32,
    /// Set when the endpoint was auto-disabled or disabled by hand.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Why. Never null when `disabled_at` is set — the schema enforces the pair.
    pub disabled_reason: Option<String>,
    /// Last 2xx.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Last failure of any kind.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Who created it.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last edited.
    pub updated_at: DateTime<Utc>,
}

/// Every column a webhook read selects, in `WebhookRow` order.
macro_rules! webhook_columns {
    () => {
        "id, workspace_id, url, description, campaign_id, subscribe_all, enabled, max_retries, \
         concurrency, timeout_ms, connect_timeout_ms, custom_headers, auth_header_ciphertext, \
         auth_header_nonce, auth_header_key_id, destination_ciphertext, destination_nonce, \
         destination_key_id, consecutive_failures, disabled_at, \
         disabled_reason, last_success_at, last_failure_at, created_by, created_at, updated_at"
    };
}

fn destination_aad(workspace: WorkspaceId, id: WebhookId) -> Aad {
    Aad::for_row(workspace.as_uuid(), "webhook", "destination", id.as_uuid())
}

pub fn seal_destination(
    keyring: &Keyring,
    workspace: WorkspaceId,
    id: WebhookId,
    url: &str,
) -> Result<Envelope, DbError> {
    Envelope::seal(
        keyring,
        DESTINATION,
        &destination_aad(workspace, id),
        url.as_bytes(),
    )
    .map_err(DbError::from)
}

impl WebhookRow {
    /// Open the URL only for a delivery. Older rows can still carry a full URL.
    pub fn open_destination(&self, keyring: &Keyring) -> Result<Zeroizing<String>, DbError> {
        let (Some(ciphertext), Some(nonce), Some(key_id)) = (
            self.destination_ciphertext.as_ref(),
            self.destination_nonce.as_deref(),
            self.destination_key_id.as_deref(),
        ) else {
            return Ok(Zeroizing::new(self.url.clone()));
        };
        let sealed = Envelope::from_columns(ciphertext.clone(), nonce, key_id, None)?;
        let url = sealed.open(
            keyring,
            DESTINATION,
            &destination_aad(self.workspace_id, self.id),
        )?;
        let text = String::from_utf8(url.to_vec()).map_err(|_| {
            DbError::Crypto("Invalid webhook URL. Replace the destination.".to_owned())
        })?;
        Ok(Zeroizing::new(text))
    }
}

/// A new endpoint, before it has an id.
#[derive(Debug, Clone)]
pub struct NewWebhook {
    /// Minted by the caller so the endpoint and its first secret land in one
    /// transaction.
    pub id: WebhookId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    pub url: String,
    pub destination: Envelope,
    pub authorization: Option<Envelope>,
    /// Operator-visible note.
    pub description: Option<String>,
    /// Restrict to one campaign.
    pub campaign_id: Option<CampaignId>,
    /// The `all_events` wildcard.
    pub subscribe_all: bool,
    /// The catalogue kinds to subscribe to. Ignored when `subscribe_all`.
    pub event_types: Vec<String>,
    /// Start enabled?
    pub enabled: bool,
    /// Retry ceiling, 0–10.
    pub max_retries: i16,
    /// Non-secret headers.
    pub custom_headers: serde_json::Value,
    /// Who asked.
    pub created_by: Option<UserId>,
}

/// Insert an endpoint and its subscriptions.
pub async fn create(conn: &mut PgConnection, new: &NewWebhook) -> Result<WebhookRow, DbError> {
    if let Some(campaign) = new.campaign_id {
        let exists: bool = sqlx::query_scalar(
            "select exists(select 1 from campaign where workspace_id = $1 and id = $2 and deleted_at is null)"
        ).bind(new.workspace_id.as_uuid()).bind(campaign.as_uuid()).fetch_one(&mut *conn).await?;
        if !exists {
            return Err(DbError::NotFound { entity: "campaign" });
        }
    }
    let row = sqlx::query_as::<_, WebhookRow>(concat!(
        "insert into webhook \
             (id, workspace_id, url, description, campaign_id, subscribe_all, enabled, \
              max_retries, custom_headers, created_by, destination_ciphertext, destination_nonce, destination_key_id, \
              auth_header_ciphertext, auth_header_nonce, auth_header_key_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) returning ",
        webhook_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(&new.url)
    .bind(new.description.as_deref())
    .bind(new.campaign_id.map(|id| id.as_uuid()))
    .bind(new.subscribe_all)
    .bind(new.enabled)
    .bind(new.max_retries)
    .bind(&new.custom_headers)
    .bind(new.created_by.map(|id| id.as_uuid()))
    .bind(&new.destination.ciphertext)
    .bind(new.destination.nonce.as_slice())
    .bind(&new.destination.key_id)
    .bind(new.authorization.as_ref().map(|sealed| &sealed.ciphertext))
    .bind(new.authorization.as_ref().map(|sealed| sealed.nonce.as_slice()))
    .bind(new.authorization.as_ref().map(|sealed| &sealed.key_id))
    .fetch_one(&mut *conn)
    .await?;

    set_subscriptions(conn, new.workspace_id, new.id, &new.event_types).await?;
    Ok(row)
}

/// Replace an endpoint's explicit subscriptions.
///
/// The wildcard lives on `webhook.subscribe_all`, not here, so a wildcard
/// endpoint legitimately has zero rows in this table.
pub async fn set_subscriptions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    event_types: &[String],
) -> Result<(), DbError> {
    sqlx::query(
        "delete from webhook_subscription \
          where webhook_id in (select id from webhook where workspace_id = $1 and id = $2)",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .execute(&mut *conn)
    .await?;

    if event_types.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "insert into webhook_subscription (webhook_id, event_type) \
         select $2, unnest($3::text[]) \
          where exists (select 1 from webhook where workspace_id = $1 and id = $2) \
         on conflict do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(event_types)
    .execute(conn)
    .await?;
    Ok(())
}

/// The kinds this endpoint subscribes to, sorted.
pub async fn subscriptions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
) -> Result<Vec<String>, DbError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "select s.event_type from webhook_subscription s \
           join webhook w on w.id = s.webhook_id \
          where w.workspace_id = $1 and w.id = $2 order by s.event_type",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

/// A page of endpoints, newest first.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    enabled: Option<bool>,
    cursor: Option<(DateTime<Utc>, WebhookId)>,
    limit: i64,
) -> Result<Vec<WebhookRow>, DbError> {
    sqlx::query_as::<_, WebhookRow>(concat!(
        "select ",
        webhook_columns!(),
        " from webhook \
          where workspace_id = $1 \
            and ($2::boolean is null or enabled = $2) \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(enabled)
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One endpoint, or [`DbError::NotFound`].
pub async fn get(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
) -> Result<WebhookRow, DbError> {
    sqlx::query_as::<_, WebhookRow>(concat!(
        "select ",
        webhook_columns!(),
        " from webhook where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound { entity: "webhook" })
}

/// The fields `PATCH /webhooks/{id}` may change.
///
/// Every field is an `Option`: absent means "leave alone". The SQL uses
/// `coalesce($n, column)` so one statement serves any subset.
#[derive(Debug, Clone, Default)]
pub struct WebhookPatch {
    /// New target URL, already re-validated by the egress guard.
    pub url: Option<String>,
    /// New note.
    pub description: Option<String>,
    /// Enable or disable. Enabling also clears `disabled_at` and the failure
    /// counter — otherwise an endpoint auto-disabled at 20 failures would be
    /// re-disabled by its 21st.
    pub enabled: Option<bool>,
    /// New retry ceiling.
    pub max_retries: Option<i16>,
    /// New header map.
    pub custom_headers: Option<serde_json::Value>,
    /// New explicit subscription list.
    pub event_types: Option<Vec<String>>,
    /// New wildcard setting.
    pub subscribe_all: Option<bool>,
    pub authorization: Option<Envelope>,
}

/// Apply a patch. Returns the updated row.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    patch: &WebhookPatch,
    destination: Option<&Envelope>,
    now: DateTime<Utc>,
) -> Result<WebhookRow, DbError> {
    let row = sqlx::query_as::<_, WebhookRow>(concat!(
        "update webhook set \
             url            = coalesce($3, url), \
             description    = coalesce($4, description), \
             enabled        = coalesce($5, enabled), \
             max_retries    = coalesce($6, max_retries), \
             custom_headers = coalesce($7, custom_headers), \
             subscribe_all  = coalesce($8, subscribe_all), \
             disabled_at     = case when $5 is true then null else disabled_at end, \
             disabled_reason = case when $5 is true then null else disabled_reason end, \
             consecutive_failures = case when $5 is true then 0 else consecutive_failures end, \
             destination_ciphertext = coalesce($10, destination_ciphertext), \
             destination_nonce = coalesce($11, destination_nonce), \
             destination_key_id = coalesce($12, destination_key_id), \
             auth_header_ciphertext = coalesce($13, auth_header_ciphertext), \
             auth_header_nonce = coalesce($14, auth_header_nonce), \
             auth_header_key_id = coalesce($15, auth_header_key_id), \
             updated_at     = $9 \
          where workspace_id = $1 and id = $2 returning ",
        webhook_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(patch.url.as_deref())
    .bind(patch.description.as_deref())
    .bind(patch.enabled)
    .bind(patch.max_retries)
    .bind(patch.custom_headers.as_ref())
    .bind(patch.subscribe_all)
    .bind(now)
    .bind(destination.map(|sealed| &sealed.ciphertext))
    .bind(destination.map(|sealed| sealed.nonce.as_slice()))
    .bind(destination.map(|sealed| &sealed.key_id))
    .bind(
        patch
            .authorization
            .as_ref()
            .map(|sealed| &sealed.ciphertext),
    )
    .bind(
        patch
            .authorization
            .as_ref()
            .map(|sealed| sealed.nonce.as_slice()),
    )
    .bind(patch.authorization.as_ref().map(|sealed| &sealed.key_id))
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(DbError::NotFound { entity: "webhook" })?;

    if let Some(types) = patch.event_types.as_deref() {
        set_subscriptions(conn, workspace, webhook, types).await?;
    }
    Ok(row)
}

/// Delete an endpoint. Subscriptions, secrets and dead letters cascade.
///
/// Returns false when there was nothing to delete, so the API can answer 404
/// rather than a misleading 204.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
) -> Result<bool, DbError> {
    let result = sqlx::query("delete from webhook where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(webhook.as_uuid())
        .execute(conn)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Every enabled endpoint that should receive one event.
///
/// The three clauses are the whole subscription model: the endpoint must be
/// enabled, its campaign scope must admit the event (an endpoint with no
/// `campaign_id` admits everything), and it must either hold the wildcard or an
/// explicit row for this kind.
pub async fn subscribers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event_type: &str,
    campaign: Option<CampaignId>,
) -> Result<Vec<WebhookRow>, DbError> {
    sqlx::query_as::<_, WebhookRow>(concat!(
        "select ",
        webhook_columns!(),
        " from webhook w \
          where w.workspace_id = $1 \
            and w.enabled \
            and (w.campaign_id is null or w.campaign_id = $3) \
            and (w.subscribe_all \
                 or exists (select 1 from webhook_subscription s \
                             where s.webhook_id = w.id and s.event_type = $2)) \
          order by w.created_at"
    ))
    .bind(workspace.as_uuid())
    .bind(event_type)
    .bind(campaign.map(|id| id.as_uuid()))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record the outcome of a delivery on the endpoint's counters.
///
/// Returns the endpoint's `consecutive_failures` **after** the update, which is
/// what the caller compares against the auto-disable threshold. Doing it in the
/// returning clause rather than a follow-up select keeps two workers from both
/// reading 19.
pub async fn record_outcome(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    succeeded: bool,
    now: DateTime<Utc>,
) -> Result<i32, DbError> {
    let row: Option<(i32,)> = sqlx::query_as(
        "update webhook set \
             consecutive_failures = case when $3 then 0 else consecutive_failures + 1 end, \
             last_success_at = case when $3 then $4 else last_success_at end, \
             last_failure_at = case when $3 then last_failure_at else $4 end, \
             updated_at = $4 \
          where workspace_id = $1 and id = $2 \
         returning consecutive_failures",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(succeeded)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(row.map_or(0, |(count,)| count))
}

/// Turn an endpoint off and say why. Never silent: the reason is stored and the
/// caller emits `webhook_disabled`.
pub async fn disable(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update webhook set enabled = false, disabled_at = $4, disabled_reason = $3, \
                            updated_at = $4 \
          where workspace_id = $1 and id = $2 and enabled",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(reason)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

// ── Secrets ─────────────────────────────────────────────────────────────────

/// One stored signing secret, as it sits in the table.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebhookSecretRow {
    /// Primary key, and the AAD's row component.
    pub id: Uuid,
    /// Parent.
    pub webhook_id: WebhookId,
    /// Sealed secret.
    pub ciphertext: Vec<u8>,
    /// Its nonce.
    pub nonce: Vec<u8>,
    /// Its key version.
    pub key_id: String,
    /// Last four characters of the plaintext.
    pub hint: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// `NULL` for the current secret; an instant for one inside its rotation
    /// grace window.
    pub valid_until: Option<DateTime<Utc>>,
    /// Set when the secret was retired early.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// An opened secret, ready to sign with.
///
/// The plaintext is [`Zeroizing`] so a dropped secret does not linger in the
/// allocator, and `Debug` prints the hint only.
#[derive(Clone)]
pub struct SigningSecret {
    /// The display hint, recorded on the delivery row so an operator can see
    /// which secret signed which attempt.
    pub hint: String,
    /// The secret itself.
    pub secret: Zeroizing<String>,
}

impl SigningSecret {
    /// Wrap a plaintext secret.
    ///
    /// Public so callers that already hold a secret — the signer in `tp-app`,
    /// and the integration tests, which are their own crates — can build one
    /// without depending on `zeroize` themselves.
    #[must_use]
    pub fn new(hint: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            hint: hint.into(),
            secret: Zeroizing::new(secret.into()),
        }
    }
}

impl core::fmt::Debug for SigningSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningSecret")
            .field("hint", &self.hint)
            .finish_non_exhaustive()
    }
}

/// The AAD binding a secret row to its tenant and its id.
fn secret_aad(workspace: WorkspaceId, secret_id: Uuid) -> Aad {
    Aad::for_row(workspace.as_uuid(), "webhook_secret", "secret", secret_id)
}

/// The last [`HINT_LEN`] characters of a secret, or the whole thing if it is
/// shorter — which it never is for a generated secret, but a hint that panics
/// on a short input is a hint that panics.
#[must_use]
pub fn hint_for(secret: &str) -> String {
    let start = secret.len().saturating_sub(HINT_LEN);
    secret.get(start..).unwrap_or(secret).to_owned()
}

/// Seal and store a new secret for an endpoint.
///
/// The caller passes the plaintext because the caller is the only place that
/// ever sees it: it goes into the response once and is never readable again.
pub async fn insert_secret(
    conn: &mut PgConnection,
    keyring: &Keyring,
    workspace: WorkspaceId,
    webhook: WebhookId,
    plaintext: &str,
    valid_until: Option<DateTime<Utc>>,
) -> Result<WebhookSecretRow, DbError> {
    let id = Uuid::now_v7();
    let aad = secret_aad(workspace, id);
    let envelope = Envelope::seal(keyring, SIGNING_SECRET, &aad, plaintext.as_bytes())
        .map_err(|error| DbError::Crypto(error.to_string()))?;

    sqlx::query_as::<_, WebhookSecretRow>(
        "insert into webhook_secret (id, webhook_id, ciphertext, nonce, key_id, hint, valid_until) \
         select $1, $2, $3, $4, $5, $6, $7 \
          where exists (select 1 from webhook where id = $2 and workspace_id = $8) \
         returning id, webhook_id, ciphertext, nonce, key_id, hint, created_at, valid_until, \
                   revoked_at",
    )
    .bind(id)
    .bind(webhook.as_uuid())
    .bind(&envelope.ciphertext)
    .bind(envelope.nonce.as_slice())
    .bind(&envelope.key_id)
    .bind(hint_for(plaintext))
    .bind(valid_until)
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound { entity: "webhook" })
}

/// Close the current secret's window, so a new one can take its place.
///
/// `grace_until` is when the old secret stops being accepted. The partial
/// unique index allows exactly one row with `valid_until is null`, so this must
/// run before [`insert_secret`] in the same transaction.
pub async fn begin_rotation(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    grace_until: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, DbError> {
    let row: Option<(DateTime<Utc>,)> = sqlx::query_as(
        "update webhook_secret set valid_until = $3 \
          where webhook_id = $2 and valid_until is null and revoked_at is null \
            and exists (select 1 from webhook where id = $2 and workspace_id = $1) \
         returning valid_until",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(grace_until)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(at,)| at))
}

/// Every secret that may sign right now, current first.
///
/// "May sign" is `revoked_at is null` and (`valid_until is null` — the current
/// one — or `valid_until > now` — one inside its grace window). Returning both
/// is what lets a receiver update its secret at any point during the window
/// rather than at an exact instant.
pub async fn signing_secrets(
    conn: &mut PgConnection,
    keyring: &Keyring,
    workspace: WorkspaceId,
    webhook: WebhookId,
    now: DateTime<Utc>,
) -> Result<Vec<SigningSecret>, DbError> {
    let rows = sqlx::query_as::<_, WebhookSecretRow>(
        "select s.id, s.webhook_id, s.ciphertext, s.nonce, s.key_id, s.hint, s.created_at, \
                s.valid_until, s.revoked_at \
           from webhook_secret s join webhook w on w.id = s.webhook_id \
          where w.workspace_id = $1 and s.webhook_id = $2 and s.revoked_at is null \
            and (s.valid_until is null or s.valid_until > $3) \
          order by s.valid_until nulls first, s.created_at desc",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(now)
    .fetch_all(conn)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let aad = secret_aad(workspace, row.id);
        let envelope = Envelope::from_columns(row.ciphertext, &row.nonce, &row.key_id, None)
            .map_err(|error| DbError::Crypto(error.to_string()))?;
        let plaintext = envelope
            .open(keyring, SIGNING_SECRET, &aad)
            .map_err(|error| DbError::Crypto(error.to_string()))?;
        let text = String::from_utf8(plaintext.to_vec())
            .map_err(|_| DbError::Crypto("a signing secret is not valid UTF-8".to_owned()))?;
        out.push(SigningSecret {
            hint: row.hint,
            secret: Zeroizing::new(text),
        });
    }
    Ok(out)
}

/// The secrets' hints and expiries, for display. Never opens the ciphertext.
pub async fn secret_hints(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
) -> Result<Vec<(String, Option<DateTime<Utc>>)>, DbError> {
    let rows: Vec<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "select s.hint, s.valid_until from webhook_secret s join webhook w on w.id = s.webhook_id \
          where w.workspace_id = $1 and s.webhook_id = $2 and s.revoked_at is null \
          order by s.valid_until nulls first, s.created_at desc",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

// ── Delivery attempts ───────────────────────────────────────────────────────

/// How one attempt ended. The values are exactly the `webhook_delivery.status`
/// check constraint, so an unknown one cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// 2xx inside the response timeout.
    Succeeded,
    /// A response arrived and it was not 2xx. 3xx counts: a redirected webhook
    /// is a misconfiguration, not a route.
    FailedStatus,
    /// No response before the timeout.
    Timeout,
    /// TCP, TLS or DNS failed.
    ConnectError,
    /// The egress guard refused the destination.
    BlockedSsrf,
    /// The endpoint was disabled between enqueue and delivery.
    SkippedDisabled,
}

impl DeliveryStatus {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::FailedStatus => "failed_status",
            Self::Timeout => "timeout",
            Self::ConnectError => "connect_error",
            Self::BlockedSsrf => "blocked_ssrf",
            Self::SkippedDisabled => "skipped_disabled",
        }
    }

    /// Did the receiver accept it?
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Succeeded)
    }

    /// Parse a stored value back. `None` for anything the constraint would have
    /// refused, which can only be a value written by a newer binary.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "succeeded" => Some(Self::Succeeded),
            "failed_status" => Some(Self::FailedStatus),
            "timeout" => Some(Self::Timeout),
            "connect_error" => Some(Self::ConnectError),
            "blocked_ssrf" => Some(Self::BlockedSsrf),
            "skipped_disabled" => Some(Self::SkippedDisabled),
            _ => None,
        }
    }
}

/// One attempt, as it will be recorded.
#[derive(Debug, Clone)]
pub struct NewAttempt {
    /// Per-attempt id, echoed in the `Outhey-Delivery-Id` header.
    pub id: WebhookDeliveryId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Endpoint.
    pub webhook_id: WebhookId,
    /// The event. Stable across retries — the consumer's idempotency key.
    pub event_id: EventId,
    /// When the event happened, not when this attempt ran.
    pub event_occurred_at: DateTime<Utc>,
    /// Catalogue kind.
    pub event_type: String,
    /// 1-based.
    pub attempt: i16,
    /// Outcome.
    pub status: DeliveryStatus,
    /// The headers we sent, with `Authorization` already redacted by the caller.
    pub request_headers: serde_json::Value,
    /// Size of the body actually sent, before truncation for storage.
    pub request_body_bytes: i32,
    /// The body, truncated to [`BODY_SNIPPET_BYTES`].
    pub request_body: Option<String>,
    /// The response status, when one arrived.
    pub response_status: Option<i32>,
    /// The response headers, when one arrived.
    pub response_headers: Option<serde_json::Value>,
    /// The response body, truncated.
    pub response_body: Option<String>,
    /// Wall time from request start to response or failure.
    pub latency_ms: Option<i32>,
    /// A structured error for the non-HTTP failures.
    pub error: Option<serde_json::Value>,
    /// Which secrets signed it, by hint.
    pub signed_with_hints: Vec<String>,
}

/// Write one attempt.
///
/// The unique index on `(webhook_id, event_id, attempt, created_at)` means a
/// re-run of the same job cannot double-count an attempt within the same
/// partition day; `on conflict do nothing` turns that into a no-op rather than
/// an aborted transaction, because the attempt did happen and the row that is
/// already there describes it.
pub async fn record_attempt(
    conn: &mut PgConnection,
    attempt: &NewAttempt,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into webhook_delivery \
             (id, created_at, workspace_id, webhook_id, event_id, event_occurred_at, event_type, \
              attempt, status, request_headers, request_body_bytes, request_body, \
              response_status, response_headers, response_body, latency_ms, error, \
              signed_with_hints) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) \
         on conflict do nothing",
    )
    .bind(attempt.id.as_uuid())
    .bind(now)
    .bind(attempt.workspace_id.as_uuid())
    .bind(attempt.webhook_id.as_uuid())
    .bind(attempt.event_id.as_uuid())
    .bind(attempt.event_occurred_at)
    .bind(&attempt.event_type)
    .bind(attempt.attempt)
    .bind(attempt.status.as_str())
    .bind(&attempt.request_headers)
    .bind(attempt.request_body_bytes)
    .bind(attempt.request_body.as_deref())
    .bind(attempt.response_status)
    .bind(attempt.response_headers.as_ref())
    .bind(attempt.response_body.as_deref())
    .bind(attempt.latency_ms)
    .bind(attempt.error.as_ref())
    .bind(&attempt.signed_with_hints)
    .execute(conn)
    .await?;
    Ok(())
}

/// One recorded attempt.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeliveryRow {
    /// Per-attempt id.
    pub id: WebhookDeliveryId,
    /// When the attempt ran, and the partition key.
    pub created_at: DateTime<Utc>,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Endpoint.
    pub webhook_id: WebhookId,
    /// Event.
    pub event_id: EventId,
    /// When the event happened.
    pub event_occurred_at: DateTime<Utc>,
    /// Catalogue kind.
    pub event_type: String,
    /// 1-based.
    pub attempt: i16,
    /// Outcome, as stored.
    pub status: String,
    /// Request headers, `Authorization` redacted.
    pub request_headers: serde_json::Value,
    /// Body size before truncation.
    pub request_body_bytes: i32,
    /// Truncated request body.
    pub request_body: Option<String>,
    /// Response status.
    pub response_status: Option<i32>,
    /// Response headers.
    pub response_headers: Option<serde_json::Value>,
    /// Truncated response body.
    pub response_body: Option<String>,
    /// Latency.
    pub latency_ms: Option<i32>,
    /// Structured error.
    pub error: Option<serde_json::Value>,
    /// Hints of the secrets that signed it.
    pub signed_with_hints: Vec<String>,
}

/// The columns a delivery read selects, in `DeliveryRow` order.
macro_rules! delivery_columns {
    () => {
        "id, created_at, workspace_id, webhook_id, event_id, event_occurred_at, event_type, \
         attempt, status, request_headers, request_body_bytes, request_body, response_status, \
         response_headers, response_body, latency_ms, error, signed_with_hints"
    };
}

/// Filters for a delivery listing.
#[derive(Debug, Clone, Default)]
pub struct DeliveryFilter {
    /// One stored status value.
    pub status: Option<String>,
    /// One catalogue kind.
    pub event_type: Option<String>,
    /// Attempts at or after this instant.
    pub from: Option<DateTime<Utc>>,
    /// Attempts strictly before this instant.
    pub to: Option<DateTime<Utc>>,
}

/// A page of attempts for one endpoint, newest first.
pub async fn list_deliveries(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    filter: &DeliveryFilter,
    cursor: Option<(DateTime<Utc>, WebhookDeliveryId)>,
    limit: i64,
) -> Result<Vec<DeliveryRow>, DbError> {
    sqlx::query_as::<_, DeliveryRow>(concat!(
        "select ",
        delivery_columns!(),
        " from webhook_delivery \
          where workspace_id = $1 and webhook_id = $2 \
            and ($3::text is null or status = $3) \
            and ($4::text is null or event_type = $4) \
            and ($5::timestamptz is null or created_at >= $5) \
            and ($6::timestamptz is null or created_at < $6) \
            and ($7::timestamptz is null or (created_at, id) < ($7, $8)) \
          order by created_at desc, id desc limit $9"
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(filter.status.as_deref())
    .bind(filter.event_type.as_deref())
    .bind(filter.from)
    .bind(filter.to)
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One attempt in full, headers included.
pub async fn get_delivery(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    delivery: WebhookDeliveryId,
) -> Result<DeliveryRow, DbError> {
    sqlx::query_as::<_, DeliveryRow>(concat!(
        "select ",
        delivery_columns!(),
        " from webhook_delivery where workspace_id = $1 and webhook_id = $2 and id = $3"
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(delivery.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound {
        entity: "webhook delivery",
    })
}

/// The highest attempt number already recorded for one (endpoint, event).
///
/// This — not the queue's own attempt counter — is the authority on how many
/// times a delivery has been tried, because a `Snooze` deliberately does not
/// consume a queue attempt and a requeued lease deliberately does.
pub async fn attempts_made(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    event: EventId,
) -> Result<i16, DbError> {
    let row: Option<(Option<i16>,)> = sqlx::query_as(
        "select max(attempt) from webhook_delivery \
          where workspace_id = $1 and webhook_id = $2 and event_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(event.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|(max,)| max).unwrap_or(0))
}

// ── Dead letters ────────────────────────────────────────────────────────────

/// A delivery that exhausted its retries.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeadLetterRow {
    /// Primary key.
    pub id: Uuid,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Endpoint.
    pub webhook_id: WebhookId,
    /// Event.
    pub event_id: EventId,
    /// When the event happened.
    pub event_occurred_at: DateTime<Utc>,
    /// Catalogue kind.
    pub event_type: String,
    /// How many attempts were made.
    pub attempts: i16,
    /// First failure.
    pub first_failed_at: DateTime<Utc>,
    /// Last failure.
    pub last_failed_at: DateTime<Utc>,
    /// The last error, structured.
    pub last_error: serde_json::Value,
    /// The exact bytes that would be re-delivered.
    pub payload: serde_json::Value,
    /// Set when an operator replayed it.
    pub replayed_at: Option<DateTime<Utc>>,
    /// Who replayed it.
    pub replayed_by: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

/// The columns a dead-letter read selects, in `DeadLetterRow` order.
macro_rules! dead_letter_columns {
    () => {
        "id, workspace_id, webhook_id, event_id, event_occurred_at, event_type, attempts, \
         first_failed_at, last_failed_at, last_error, payload, replayed_at, replayed_by, created_at"
    };
}

/// A delivery to dead-letter.
#[derive(Debug, Clone)]
pub struct NewDeadLetter {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Endpoint.
    pub webhook_id: WebhookId,
    /// Event.
    pub event_id: EventId,
    /// When the event happened.
    pub event_occurred_at: DateTime<Utc>,
    /// Catalogue kind.
    pub event_type: String,
    /// Attempts made.
    pub attempts: i16,
    /// First failure.
    pub first_failed_at: DateTime<Utc>,
    /// Last failure.
    pub last_failed_at: DateTime<Utc>,
    /// The last error.
    pub last_error: serde_json::Value,
    /// The envelope as it would be re-delivered, byte-for-byte.
    pub payload: serde_json::Value,
}

/// Move a delivery to the dead-letter queue.
///
/// Idempotent on `(webhook_id, event_id)`: a job that dead-letters, dies before
/// acknowledging and runs again updates the existing row instead of failing on
/// the unique constraint.
pub async fn dead_letter(
    conn: &mut PgConnection,
    letter: &NewDeadLetter,
) -> Result<DeadLetterRow, DbError> {
    sqlx::query_as::<_, DeadLetterRow>(concat!(
        "insert into webhook_dead_letter \
             (id, workspace_id, webhook_id, event_id, event_occurred_at, event_type, attempts, \
              first_failed_at, last_failed_at, last_error, payload) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) \
         on conflict (webhook_id, event_id) do update set \
             attempts = greatest(webhook_dead_letter.attempts, excluded.attempts), \
             last_failed_at = greatest(webhook_dead_letter.last_failed_at, \
                                       excluded.last_failed_at), \
             last_error = excluded.last_error \
         returning ",
        dead_letter_columns!()
    ))
    .bind(Uuid::now_v7())
    .bind(letter.workspace_id.as_uuid())
    .bind(letter.webhook_id.as_uuid())
    .bind(letter.event_id.as_uuid())
    .bind(letter.event_occurred_at)
    .bind(&letter.event_type)
    .bind(letter.attempts)
    .bind(letter.first_failed_at)
    .bind(letter.last_failed_at)
    .bind(&letter.last_error)
    .bind(&letter.payload)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// A page of dead letters, newest first.
pub async fn list_dead_letters(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    cursor: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<DeadLetterRow>, DbError> {
    sqlx::query_as::<_, DeadLetterRow>(concat!(
        "select ",
        dead_letter_columns!(),
        " from webhook_dead_letter \
          where workspace_id = $1 and webhook_id = $2 \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One dead letter, for a replay.
pub async fn get_dead_letter(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    event: EventId,
) -> Result<DeadLetterRow, DbError> {
    sqlx::query_as::<_, DeadLetterRow>(concat!(
        "select ",
        dead_letter_columns!(),
        " from webhook_dead_letter where workspace_id = $1 and webhook_id = $2 and event_id = $3"
    ))
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(event.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound {
        entity: "webhook dead letter",
    })
}

/// Stamp a dead letter as replayed. The row stays: it is the evidence that the
/// delivery once failed, and deleting it on replay loses that.
pub async fn mark_replayed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    event: EventId,
    by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update webhook_dead_letter set replayed_at = $5, replayed_by = $4 \
          where workspace_id = $1 and webhook_id = $2 and event_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(event.as_uuid())
    .bind(by.map(|id| id.as_uuid()))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete dead letters created before `before`. Returns how many went.
pub async fn purge_dead_letters(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    webhook: WebhookId,
    before: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "delete from webhook_dead_letter \
          where workspace_id = $1 and webhook_id = $2 and created_at < $3",
    )
    .bind(workspace.as_uuid())
    .bind(webhook.as_uuid())
    .bind(before)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

// ── The event-type catalogue ────────────────────────────────────────────────

/// One published event kind.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventTypeRow {
    /// Stable name, e.g. `reply_received`. Never renamed once shipped.
    pub name: String,
    /// Grouping for the UI.
    pub category: String,
    /// One sentence, shown next to the checkbox.
    pub description: String,
    /// A `$ref` into the generated OpenAPI components.
    pub payload_schema_ref: String,
    /// The API version that introduced it.
    pub since_version: String,
    /// True for `lead_<custom_label_slug>` rows, which belong to one workspace.
    pub is_custom_label: bool,
    /// The owning workspace, for a custom label.
    pub workspace_id: Option<WorkspaceId>,
    /// Set when the kind is on its way out. Still deliverable.
    pub deprecated_at: Option<DateTime<Utc>>,
}

/// The catalogue this workspace can subscribe to: every built-in, plus this
/// workspace's own custom labels.
pub async fn list_event_types(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<EventTypeRow>, DbError> {
    // outhey:cross-tenant-ok the built-in rows have workspace_id IS NULL and
    // are a published catalogue; the tenant-scoped half is filtered explicitly.
    sqlx::query_as::<_, EventTypeRow>(
        "select name, category, description, payload_schema_ref, since_version, is_custom_label, \
                workspace_id, deprecated_at \
           from webhook_event_type \
          where workspace_id is null or workspace_id = $1 \
          order by category, name",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Which of `names` the catalogue does not know, so the API can name every bad
/// one in a single 422 rather than the first.
pub async fn unknown_event_types(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    names: &[String],
) -> Result<Vec<String>, DbError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    // outhey:cross-tenant-ok the built-in half of the catalogue is global by
    // design; the custom-label half is filtered to this workspace.
    let rows: Vec<(String,)> = sqlx::query_as(
        "select candidate from unnest($2::text[]) as candidate \
          where not exists (select 1 from webhook_event_type t \
                             where t.name = candidate \
                               and (t.workspace_id is null or t.workspace_id = $1))",
    )
    .bind(workspace.as_uuid())
    .bind(names)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

/// A built-in catalogue entry, as the application defines it.
///
/// The rows are seeded by migration `0153_webhook_event_catalog.sql`; this
/// struct is how the application talks about them, and
/// [`upsert_builtin_event_types`] is the idempotent reconciliation that keeps a
/// database seeded by an older release in step with this binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinEventType {
    /// Stable name.
    pub name: &'static str,
    /// Category, one of the values the check constraint allows.
    pub category: &'static str,
    /// One sentence.
    pub description: &'static str,
    /// The OpenAPI `$ref`.
    pub payload_schema_ref: &'static str,
    /// Introduced in.
    pub since_version: &'static str,
}

/// Insert or refresh the built-in catalogue rows.
///
/// Idempotent, and never touches a custom-label row: the `where workspace_id is
/// null` on the update means a workspace's `lead_<slug>` entry cannot be
/// overwritten by a built-in of the same name.
pub async fn upsert_builtin_event_types(
    conn: &mut PgConnection,
    types: &[BuiltinEventType],
) -> Result<u64, DbError> {
    if types.is_empty() {
        return Ok(0);
    }
    let names: Vec<String> = types.iter().map(|t| t.name.to_owned()).collect();
    let categories: Vec<String> = types.iter().map(|t| t.category.to_owned()).collect();
    let descriptions: Vec<String> = types.iter().map(|t| t.description.to_owned()).collect();
    let refs: Vec<String> = types
        .iter()
        .map(|t| t.payload_schema_ref.to_owned())
        .collect();
    let versions: Vec<String> = types.iter().map(|t| t.since_version.to_owned()).collect();

    // outhey:cross-tenant-ok built-in rows are the published catalogue and
    // carry no workspace_id at all.
    let result = sqlx::query(
        "insert into webhook_event_type \
             (name, category, description, payload_schema_ref, since_version, is_custom_label) \
         select name, category, description, payload_schema_ref, since_version, false \
           from unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) \
                as t(name, category, description, payload_schema_ref, since_version) \
         on conflict (name) do update set \
             category = excluded.category, \
             description = excluded.description, \
             payload_schema_ref = excluded.payload_schema_ref, \
             since_version = excluded.since_version \
          where webhook_event_type.workspace_id is null",
    )
    .bind(&names)
    .bind(&categories)
    .bind(&descriptions)
    .bind(&refs)
    .bind(&versions)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Register a workspace's custom label as a subscribable kind.
///
/// Called when a label is created. The name is never updated afterwards, per
/// `0150_webhook_event_type.sql`: an endpoint subscribed to `lead_hot_lead`
/// must not silently start meaning something else because someone renamed the
/// label.
pub async fn upsert_custom_label_type(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    name: &str,
    description: &str,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "insert into webhook_event_type \
             (name, category, description, payload_schema_ref, since_version, is_custom_label, \
              workspace_id) \
         values ($2, 'lead_status', $3, '#/components/schemas/LeadStatusEvent', '1.0', true, $1) \
         on conflict (name) do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(description)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_delivery_status_round_trips_through_its_stored_value() {
        // The strings are a CHECK constraint in 0152_webhook.sql. A typo here
        // is an insert that fails at 3 a.m. rather than at compile time, so the
        // round trip is asserted rather than assumed.
        for status in [
            DeliveryStatus::Succeeded,
            DeliveryStatus::FailedStatus,
            DeliveryStatus::Timeout,
            DeliveryStatus::ConnectError,
            DeliveryStatus::BlockedSsrf,
            DeliveryStatus::SkippedDisabled,
        ] {
            assert_eq!(DeliveryStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(DeliveryStatus::parse("delivered"), None);
    }

    #[test]
    fn only_a_2xx_counts_as_success() {
        assert!(DeliveryStatus::Succeeded.is_success());
        for status in [
            DeliveryStatus::FailedStatus,
            DeliveryStatus::Timeout,
            DeliveryStatus::ConnectError,
            DeliveryStatus::BlockedSsrf,
            DeliveryStatus::SkippedDisabled,
        ] {
            assert!(
                !status.is_success(),
                "{} must not reset the failure counter",
                status.as_str()
            );
        }
    }

    #[test]
    fn a_hint_is_the_tail_and_never_panics_on_a_short_secret() {
        assert_eq!(hint_for("0123456789abcdef"), "cdef");
        assert_eq!(hint_for("ab"), "ab");
        assert_eq!(hint_for(""), "");
        assert_eq!(hint_for("abcd").len(), HINT_LEN);
    }

    #[test]
    fn the_aad_binds_a_secret_to_its_tenant_and_its_row() {
        let workspace = WorkspaceId::new();
        let other = WorkspaceId::new();
        let id = Uuid::now_v7();
        assert_eq!(secret_aad(workspace, id), secret_aad(workspace, id));
        assert_ne!(
            secret_aad(workspace, id),
            secret_aad(other, id),
            "a secret sealed for one workspace must not open under another"
        );
        assert_ne!(
            secret_aad(workspace, id),
            secret_aad(workspace, Uuid::now_v7()),
            "a secret sealed for one row must not open on another"
        );
    }
}
