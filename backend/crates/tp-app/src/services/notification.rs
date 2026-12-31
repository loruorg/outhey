//! Notification routing: channels, policies, and actually telling somebody.
//!
//! The protection system has been able to pause a campaign since WP-10. Until
//! this module existed, nothing told anyone it had: `docs/self-host/runbook.md`
//! had to say so in as many words, and an operator's first sign of an
//! auto-pause was a quiet dashboard the next morning. A paused campaign nobody
//! hears about is the failure this module exists to prevent.
//!
//! # The three decisions, in order
//!
//! 1. **Who.** Every live member of the workspace whose effective policy admits
//!    this severity. A member with no policy row is included at the schema's
//!    defaults — the product must not get quieter the less it is configured.
//! 2. **When.** Quiet hours hold `info` and `warning`; `critical` ignores them,
//!    which is the policy `0125_notification.sql` states in a comment beside the
//!    columns. A held notification is written with status
//!    `suppressed_quiet_hours`, so it is *batched*, never dropped, and the
//!    digest tick delivers it when the window ends.
//! 3. **Where.** In-app always (it is a row, and rows are free), plus the
//!    channels the workspace configured that accept this severity.
//!
//! Every one of those decisions leaves a `notification_delivery` row naming
//! itself. "Why did nobody get told" is a query.
//!
//! # Where quiet hours live
//!
//! **`notification_policy` is the home.** `user_notification_preference` also
//! carries `quiet_hours_start`/`_end`, and it defers: it is read only when the
//! user has no policy row for the workspace in question. The reason is agency
//! shaped — one person may work two clients in two timezones, and a single
//! instance-wide window would mute the wrong one — and [`EffectivePolicy`]
//! records which of the two answered, so the setting a person sees in the UI
//! can say where the value came from.
//!
//! # Egress
//!
//! A notification webhook URL is workspace-supplied, which makes it
//! attacker-supplied. Every POST goes through
//! [`tp_mail::egress::EgressGuard`] under [`Purpose::Integration`], which
//! resolves, validates every answer, pins the address and re-checks the peer
//! after connect. The URL is checked again at write time so an operator gets a
//! `422` rather than a channel that silently never fires.

mod cloudflare;

use std::sync::Arc;

use chrono::{DateTime, Datelike as _, NaiveTime, TimeZone as _, Utc};
use chrono_tz::Tz;
use serde_json::json;
use tp_db::WorkspaceScope;
use tp_db::repo::{incident as incident_repo, notification as repo};
use tp_domain::error::DomainError;
use tp_domain::ids::{IncidentId, UserId, WorkspaceId};
use tp_mail::egress::{EgressDenial, Purpose};
use tp_mail::mime::build::{Mailbox, OutboundMessage, mint_message_id};
use tp_mail::smtp::auth::SmtpCredentials;
use tp_mail::smtp::transport::{Security, SmtpEndpoint, SmtpTransport};
use uuid::Uuid;

use crate::AppCtx;
use crate::services::domain::egress_guard;
use crate::services::mailbox::mail_tls;

/// The timezone type a quiet-hours window is read in.
///
/// Re-exported because [`EffectivePolicy::timezone`] crosses this module's
/// public API: a caller that constructs or inspects a policy should not have to
/// add a `chrono-tz` dependency it does not otherwise want.
pub use chrono_tz::Tz as Timezone;

/// The channel kinds this build can actually deliver to.
///
/// `0125_notification.sql` allows seven. Four of them (`slack`, `teams`,
/// `web_push`, `prometheus`) have no transport in this build, and a channel
/// that stores fine and never fires is worse than a refusal — it looks
/// configured. `in_app` is not in this list because it is not a channel: it is
/// a delivery row written for every recipient whose policy asks for it, with no
/// endpoint to configure.
pub const DELIVERABLE_KINDS: [&str; 2] = ["email", "webhook"];

/// Channel kinds the schema allows and this build cannot deliver to.
///
/// Named rather than merely absent, so the `422` can say which ones and an
/// operator is not left guessing whether they mistyped.
pub const UNIMPLEMENTED_KINDS: [&str; 4] = ["slack", "teams", "web_push", "prometheus"];

/// How long the duplicate guard looks back.
///
/// A protection rule re-evaluates every minute and an incident stays open until
/// it clears; without this, one incident would be one email a minute. An hour
/// is comfortably longer than any rule's evaluation interval and short enough
/// that a genuinely recurring condition is re-reported the same day.
pub const DUPLICATE_WINDOW_HOURS: i64 = 1;

/// The window must be positive, or the guard collapses and every evaluation
/// re-sends.
///
/// The *real* invariant — that this exceeds the `protection_evaluate` interval —
/// cannot be checked here: that interval is seeded in `scheduler_tick` by
/// migration `0061`, so it is data, not a Rust constant. A database-gated test
/// in `tests/notification_routing.rs` compares them against the live schema.
/// Asserting `>= 1` alone would look like a check of the coupling while testing
/// nothing about it.
const _: () = assert!(
    DUPLICATE_WINDOW_HOURS > 0,
    "a non-positive duplicate window sends one email per evaluation"
);

/// The largest number of held items one digest carries.
///
/// A ceiling, not a target: a digest of ten thousand lines is not a digest. The
/// remainder stays held and the next digest carries it, which is visible in the
/// tick's report rather than silently discarded.
pub const DIGEST_MAX_ITEMS: i64 = 200;

/// The response-body prefix kept from a failed webhook POST.
const SNIPPET_CHARS: usize = 256;

// ── Severity ────────────────────────────────────────────────────────────────

/// How loud a notification is. The three values `0125_notification.sql` allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Worth knowing. Never urgent, always digestible.
    Info,
    /// Something is degrading.
    Warning,
    /// Sending has stopped, or is about to. **Ignores quiet hours.**
    Critical,
}

impl Severity {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// Parse the stored spelling. Unknown values are not guessed at.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Whether quiet hours may hold this.
    ///
    /// They may not hold a `critical`: the whole point of the severity is that
    /// sending has stopped, and a four-hour delay on that is the outage the
    /// notification exists to shorten.
    #[must_use]
    pub const fn respects_quiet_hours(self) -> bool {
        !matches!(self, Self::Critical)
    }
}

/// How often a person wants held items rolled up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cadence {
    /// Never batch. Held items are still delivered — when quiet hours end.
    Off,
    /// Roll up every hour.
    Hourly,
    /// Roll up once a day, at `digest_send_at`.
    Daily,
}

impl Cadence {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Hourly => "hourly",
            Self::Daily => "daily",
        }
    }

    /// Parse the stored spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "hourly" => Some(Self::Hourly),
            "daily" => Some(Self::Daily),
            _ => None,
        }
    }
}

/// Which table answered for this person's quiet hours.
///
/// Surfaced on the API so a settings screen can say "inherited from your
/// account preferences" rather than showing a value with no provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySource {
    /// A `notification_policy` row for this workspace. The home.
    Workspace,
    /// `user_notification_preference`, because there is no policy row.
    AccountPreference,
    /// Neither exists; the schema's defaults apply.
    Default,
}

impl PolicySource {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace_policy",
            Self::AccountPreference => "account_preference",
            Self::Default => "default",
        }
    }
}

/// One recipient's resolved routing.
#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    /// Who.
    pub user_id: UserId,
    /// Their address.
    pub email: String,
    /// Their name, for the `To` header.
    pub name: String,
    /// The weakest severity that reaches them.
    pub min_severity: Severity,
    /// The nightly hold, when they have one.
    pub quiet_hours: Option<(NaiveTime, NaiveTime)>,
    /// The zone the window is read in.
    pub timezone: Tz,
    /// How they want held items rolled up.
    pub cadence: Cadence,
    /// When a daily digest goes out, in `timezone`.
    pub digest_send_at: NaiveTime,
    /// Which channel kinds they accept.
    pub channels: Vec<String>,
    /// Which table answered.
    pub source: PolicySource,
}

impl EffectivePolicy {
    /// Resolve one member row into routing.
    ///
    /// This is the deferral rule in code: a `notification_policy` row wins
    /// outright, and `user_notification_preference` is consulted only when
    /// there is none.
    #[must_use]
    pub fn resolve(row: &repo::PolicyRecipientRow) -> Self {
        let has_policy = row.min_severity.is_some();
        let quiet_from_policy = match (row.quiet_hours_start, row.quiet_hours_end) {
            (Some(start), Some(end)) => Some((start, end)),
            _ => None,
        };
        let quiet_from_preference =
            match (row.fallback_quiet_hours_start, row.fallback_quiet_hours_end) {
                (Some(start), Some(end)) => Some((start, end)),
                _ => None,
            };

        let (quiet_hours, source) = if has_policy {
            // A policy row exists, so it is the whole answer — including the
            // answer "no quiet hours", which must not fall through to the
            // account preference. Deferring in that case would make clearing
            // the workspace window silently re-inherit the instance-wide one.
            (quiet_from_policy, PolicySource::Workspace)
        } else if quiet_from_preference.is_some() {
            (quiet_from_preference, PolicySource::AccountPreference)
        } else {
            (None, PolicySource::Default)
        };

        // An unparseable zone falls back to the user's account timezone and then
        // to UTC rather than erroring: a bad string in one row must not stop
        // every other member being told.
        let timezone = row
            .quiet_hours_tz
            .as_deref()
            .and_then(|zone| zone.parse::<Tz>().ok())
            .or_else(|| row.timezone.parse::<Tz>().ok())
            .unwrap_or(Tz::UTC);

        Self {
            user_id: UserId::from_uuid(row.user_id),
            email: row.email.clone(),
            name: row.name.clone(),
            min_severity: row
                .min_severity
                .as_deref()
                .and_then(Severity::parse)
                .unwrap_or(Severity::Warning),
            quiet_hours,
            timezone,
            cadence: row
                .digest_cadence
                .as_deref()
                .and_then(Cadence::parse)
                .unwrap_or(Cadence::Daily),
            digest_send_at: row
                .digest_send_at
                .unwrap_or_else(|| NaiveTime::from_hms_opt(8, 0, 0).unwrap_or(NaiveTime::MIN)),
            channels: row
                .channels_enabled
                .clone()
                .unwrap_or_else(|| vec!["in_app".to_owned(), "email".to_owned()]),
            source,
        }
    }

    /// Does this person want to hear about `severity` at all?
    #[must_use]
    pub fn accepts(&self, severity: Severity) -> bool {
        severity >= self.min_severity
    }

    /// Is `now` inside this person's quiet hours?
    #[must_use]
    pub fn is_quiet_at(&self, now: DateTime<Utc>) -> bool {
        let Some((start, end)) = self.quiet_hours else {
            return false;
        };
        in_window(now.with_timezone(&self.timezone).time(), start, end)
    }
}

/// Is a wall-clock time inside `[start, end)`, allowing the window to wrap
/// midnight?
///
/// `22:00`–`07:00` is the common case and it wraps; `12:00`–`14:00` does not.
/// Written as one function because getting the wrap wrong in one of two places
/// is how a quiet-hours bug survives review.
#[must_use]
pub fn in_window(now: NaiveTime, start: NaiveTime, end: NaiveTime) -> bool {
    if start <= end {
        now >= start && now < end
    } else {
        now >= start || now < end
    }
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Everything this service can refuse.
#[derive(Debug, thiserror::Error)]
pub enum NotificationError {
    /// A row that must exist does not, or belongs to another workspace.
    #[error("not found")]
    NotFound,
    /// Field validation.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// The egress guard refused a URL.
    #[error("{0}")]
    Blocked(EgressDenial),
    /// A channel kind the schema allows and this build cannot deliver to.
    #[error("`{kind}` channels are not implemented on this instance")]
    UnimplementedKind {
        /// Which one was asked for.
        kind: String,
    },
    /// This instance has no transactional SMTP configured.
    #[error("this instance has no transactional SMTP configured")]
    NoMailTransport,
    /// The state machine has no such transition.
    #[error("{0}")]
    Conflict(String),
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] tp_db::DbError),
}

impl From<EgressDenial> for NotificationError {
    fn from(denial: EgressDenial) -> Self {
        Self::Blocked(denial)
    }
}

// ── What gets sent ──────────────────────────────────────────────────────────

/// One thing worth telling somebody about.
#[derive(Debug, Clone)]
pub struct Notification {
    /// A stable machine name: `incident_opened`, `campaign_paused`, …
    pub event: String,
    /// The one-line summary. Also the email subject.
    pub subject: String,
    /// The plain-text body. Plain text on purpose: an alert that renders
    /// differently in two clients is an alert somebody will misread.
    pub body: String,
    /// How loud.
    pub severity: Severity,
    /// The incident behind it, when there is one.
    pub incident_id: Option<IncidentId>,
    /// Structured detail for the webhook payload. Never rendered into the
    /// email, so a change here cannot alter what a human reads.
    pub data: serde_json::Value,
}

/// What one [`NotificationService::notify`] call did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct NotifyReport {
    /// In-app rows written.
    pub in_app: u32,
    /// Emails accepted by the relay.
    pub emails_sent: u32,
    /// Webhook POSTs the receiver accepted.
    pub webhooks_sent: u32,
    /// Attempts that failed. Each one is a `failed` row with its error.
    pub failed: u32,
    /// Notifications held for quiet hours. **Held, not dropped**: the digest
    /// tick delivers them when the window ends.
    pub held: u32,
    /// Notifications suppressed because the same one went out inside
    /// [`DUPLICATE_WINDOW_HOURS`].
    pub duplicates: u32,
}

// ── The service ─────────────────────────────────────────────────────────────

/// Channels, policies, and the delivery path.
#[derive(Debug, Clone)]
pub struct NotificationService {
    ctx: AppCtx,
}

impl NotificationService {
    /// Build over the application context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    // ── Channels ────────────────────────────────────────────────────────────

    /// A page of channels for this workspace, plus the instance-level ones.
    pub async fn list_channels(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<repo::NotificationChannelRow>, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = repo::list_channels(&mut conn, workspace, after, limit).await?;
        Ok(rows)
    }

    /// One channel.
    pub async fn channel(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<repo::NotificationChannelRow, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::channel(&mut conn, workspace, id).await?)
    }

    /// Create a channel.
    ///
    /// The kind is checked against [`DELIVERABLE_KINDS`] first: storing a
    /// `slack` row this build cannot deliver to would look configured and be
    /// silent, which is precisely the failure this package exists to remove.
    /// A webhook URL is validated through the egress guard here as well as at
    /// delivery time — the check at write time is the courtesy that turns a
    /// silent never-fires into a `422`.
    pub async fn create_channel(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        new: repo::NewChannel,
    ) -> Result<repo::NotificationChannelRow, NotificationError> {
        Self::check_kind(&new.kind)?;
        if new.kind == "webhook" {
            self.check_webhook_url(&new.config)?;
        }
        if new.kind == "email" {
            check_email_config(&new.config)?;
        }
        let keyring = self.ctx.keyring().map(Arc::clone);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let row = repo::insert_channel(&mut tx, keyring.as_deref(), workspace, &new).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(row)
    }

    /// Update a channel's mutable half.
    pub async fn update_channel(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
        patch: repo::ChannelPatch,
    ) -> Result<repo::NotificationChannelRow, NotificationError> {
        if let Some(config) = patch.config.as_ref() {
            let existing = {
                let mut conn = scope.acquire(self.ctx.pool()).await?;
                repo::channel(&mut conn, workspace, id).await?
            };
            if existing.kind == "webhook" {
                self.check_webhook_url(config)?;
            }
            if existing.kind == "email" {
                check_email_config(config)?;
            }
        }
        let keyring = self.ctx.keyring().map(Arc::clone);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let row = repo::update_channel(&mut tx, keyring.as_deref(), workspace, id, &patch).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(row)
    }

    /// Delete a channel.
    pub async fn delete_channel(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<(), NotificationError> {
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let deleted = repo::delete_channel(&mut tx, workspace, id).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        if deleted {
            Ok(())
        } else {
            Err(NotificationError::NotFound)
        }
    }

    /// Send a sample through one channel and report exactly what came back.
    ///
    /// Recorded in the delivery log alongside real attempts: an operator who
    /// has to look in two places for "did my channel answer" will eventually
    /// look in the wrong one.
    pub async fn test_channel(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<repo::NotificationDeliveryRow, NotificationError> {
        let channel = {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            repo::channel(&mut conn, workspace, id).await?
        };
        // `repo::channel` deliberately admits the instance-level rows
        // (`workspace_id is null`) so a tenant can *see* that this instance
        // routes criticals somewhere. Acting on one is a different thing: a
        // test posts to the operator's own webhook or mails the operator's own
        // address list, on a tenant's say-so, and then fails at the write —
        // `record_channel_attempt` updates a row whose new image cannot satisfy
        // `notification_channel_tenant`'s WITH CHECK, so the transaction aborts
        // *after* the outbound request has already gone. Refuse before either.
        if channel.workspace_id != Some(workspace.as_uuid()) {
            return Err(NotificationError::NotFound);
        }
        let notification = Notification {
            event: "test".to_owned(),
            subject: format!("Outhey test notification — {}", channel.name),
            body: "This is a test notification from Outhey. Nothing is wrong.\n\nIf you are \
                   reading it, this channel works."
                .to_owned(),
            severity: Severity::Info,
            incident_id: None,
            data: json!({ "test": true }),
        };
        let outcome = self
            .deliver_to_channel(workspace, &channel, &notification, None)
            .await;
        let now = self.ctx.now();
        let (status, error) = match outcome {
            Ok(()) => ("sent", None),
            Err(detail) => ("failed", Some(detail)),
        };

        let mut tx = scope.begin(self.ctx.pool()).await?;
        let row = repo::insert_delivery(
            &mut tx,
            workspace,
            &repo::NewDelivery {
                id: Uuid::now_v7(),
                channel_id: Some(channel.id),
                user_id: None,
                incident_id: None,
                kind: channel.kind.clone(),
                subject: notification.subject.clone(),
                severity: notification.severity.as_str().to_owned(),
                status: status.to_owned(),
                attempted_at: now,
                delivered_at: (status == "sent").then_some(now),
                error: error.clone(),
            },
        )
        .await?;
        repo::record_channel_attempt(&mut tx, channel.id, status == "sent", now).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(row)
    }

    // ── Policies ────────────────────────────────────────────────────────────

    /// One person's routing for one workspace, resolved.
    pub async fn policy(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        user: UserId,
    ) -> Result<EffectivePolicy, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = repo::recipients(&mut conn, workspace).await?;
        rows.iter()
            .find(|row| row.user_id == user.as_uuid())
            .map(EffectivePolicy::resolve)
            .ok_or(NotificationError::NotFound)
    }

    /// Create or update one person's routing.
    pub async fn set_policy(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        user: UserId,
        patch: repo::PolicyPatch,
    ) -> Result<EffectivePolicy, NotificationError> {
        validate_policy(&patch)?;
        let mut tx = scope.begin(self.ctx.pool()).await?;
        repo::upsert_policy(&mut tx, workspace, user, &patch).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        self.policy(scope, workspace, user).await
    }

    // ── The delivery log ────────────────────────────────────────────────────

    /// A page of the delivery log.
    pub async fn deliveries(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &repo::DeliveryFilter,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<repo::NotificationDeliveryRow>, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_deliveries(&mut conn, workspace, filter, after, limit).await?)
    }

    /// One delivery, with its attempt history.
    pub async fn delivery(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<repo::NotificationDeliveryRow, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::delivery(&mut conn, workspace, id).await?)
    }

    // ── The routing path ────────────────────────────────────────────────────

    /// Tell everyone who should know.
    ///
    /// Runs under a system scope for one workspace: the caller is the scheduler
    /// or a job, not a request, and there is no user whose membership could be
    /// checked. Every write names `workspace_id` and the RLS policy on all three
    /// tables is keyed on it, so "system for one workspace" is still one
    /// tenant's data.
    pub async fn notify(
        &self,
        workspace: WorkspaceId,
        notification: &Notification,
    ) -> Result<NotifyReport, NotificationError> {
        let scope = WorkspaceScope::system_for(workspace);
        let now = self.ctx.now();
        let since = now
            .checked_sub_signed(chrono::Duration::hours(DUPLICATE_WINDOW_HOURS))
            .unwrap_or(now);

        let (recipients, channels) = {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            let recipients = repo::recipients(&mut conn, workspace).await?;
            let channels =
                repo::deliverable_channels(&mut conn, workspace, notification.severity.as_str())
                    .await?;
            (recipients, channels)
        };

        let mut report = NotifyReport::default();
        self.notify_people(
            &scope,
            workspace,
            notification,
            &recipients,
            now,
            since,
            &mut report,
        )
        .await?;
        self.notify_channels(
            &scope,
            workspace,
            notification,
            &channels,
            now,
            since,
            &mut report,
        )
        .await?;
        Ok(report)
    }

    /// One person-directed delivery row.
    ///
    /// The five outcomes in `notify_people` differ only in `status` and the
    /// failure payload, so the shape of the row lives in one place and cannot
    /// drift between the suppressed, sent and failed paths.
    fn user_delivery(
        notification: &Notification,
        user_id: UserId,
        kind: &str,
        status: &str,
        now: DateTime<Utc>,
        error: Option<serde_json::Value>,
    ) -> repo::NewDelivery {
        repo::NewDelivery {
            id: Uuid::now_v7(),
            channel_id: None,
            user_id: Some(user_id),
            incident_id: notification.incident_id,
            kind: kind.to_owned(),
            subject: notification.subject.clone(),
            severity: notification.severity.as_str().to_owned(),
            status: status.to_owned(),
            attempted_at: now,
            delivered_at: (status == "sent").then_some(now),
            error,
        }
    }

    /// Per person: in-app, and email when they asked for it.
    async fn notify_people(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        notification: &Notification,
        recipients: &[repo::PolicyRecipientRow],
        now: DateTime<Utc>,
        since: DateTime<Utc>,
        report: &mut NotifyReport,
    ) -> Result<(), NotificationError> {
        for row in recipients {
            let policy = EffectivePolicy::resolve(row);
            if !policy.accepts(notification.severity) {
                continue;
            }
            let quiet = notification.severity.respects_quiet_hours() && policy.is_quiet_at(now);

            for kind in ["in_app", "email"] {
                if !policy.channels.iter().any(|wanted| wanted == kind) {
                    continue;
                }
                let duplicate = {
                    let mut conn = scope.acquire(self.ctx.pool()).await?;
                    repo::recently_notified(
                        &mut conn,
                        workspace,
                        notification.incident_id,
                        Some(policy.user_id),
                        kind,
                        since,
                    )
                    .await?
                };
                if duplicate {
                    report.duplicates = report.duplicates.saturating_add(1);
                    self.log(
                        scope,
                        workspace,
                        &Self::user_delivery(
                            notification,
                            policy.user_id,
                            kind,
                            "suppressed_duplicate",
                            now,
                            None,
                        ),
                    )
                    .await?;
                    continue;
                }

                // An in-app notification is a row; quiet hours have nothing to
                // hold it from, because nothing wakes anybody up. Only the
                // email is held.
                if quiet && kind == "email" {
                    report.held = report.held.saturating_add(1);
                    self.log(
                        scope,
                        workspace,
                        &Self::user_delivery(
                            notification,
                            policy.user_id,
                            kind,
                            "suppressed_quiet_hours",
                            now,
                            None,
                        ),
                    )
                    .await?;
                    continue;
                }

                if kind == "in_app" {
                    report.in_app = report.in_app.saturating_add(1);
                    self.log(
                        scope,
                        workspace,
                        &Self::user_delivery(notification, policy.user_id, kind, "sent", now, None),
                    )
                    .await?;
                    continue;
                }

                let outcome = self
                    .send_mail(
                        &policy.email,
                        &policy.name,
                        &notification.subject,
                        &notification.body,
                    )
                    .await;
                let (status, error) = match outcome {
                    Ok(()) => {
                        report.emails_sent = report.emails_sent.saturating_add(1);
                        ("sent", None)
                    }
                    Err(detail) => {
                        report.failed = report.failed.saturating_add(1);
                        ("failed", Some(detail))
                    }
                };
                self.log(
                    scope,
                    workspace,
                    &Self::user_delivery(notification, policy.user_id, kind, status, now, error),
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Per channel: the workspace's own routing.
    async fn notify_channels(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        notification: &Notification,
        channels: &[repo::NotificationChannelRow],
        now: DateTime<Utc>,
        since: DateTime<Utc>,
        report: &mut NotifyReport,
    ) -> Result<(), NotificationError> {
        for channel in channels {
            if !DELIVERABLE_KINDS.iter().any(|kind| *kind == channel.kind) {
                continue;
            }
            let duplicate = {
                let mut conn = scope.acquire(self.ctx.pool()).await?;
                repo::recently_notified(
                    &mut conn,
                    workspace,
                    notification.incident_id,
                    None,
                    &channel.kind,
                    since,
                )
                .await?
            };
            if duplicate {
                report.duplicates = report.duplicates.saturating_add(1);
                continue;
            }

            let outcome = self
                .deliver_to_channel(workspace, channel, notification, Some(scope))
                .await;
            let (status, error) = match outcome {
                Ok(()) => {
                    if channel.kind == "webhook" {
                        report.webhooks_sent = report.webhooks_sent.saturating_add(1);
                    } else {
                        report.emails_sent = report.emails_sent.saturating_add(1);
                    }
                    ("sent", None)
                }
                Err(detail) => {
                    report.failed = report.failed.saturating_add(1);
                    ("failed", Some(detail))
                }
            };
            self.log(
                scope,
                workspace,
                &repo::NewDelivery {
                    id: Uuid::now_v7(),
                    channel_id: Some(channel.id),
                    user_id: None,
                    incident_id: notification.incident_id,
                    kind: channel.kind.clone(),
                    subject: notification.subject.clone(),
                    severity: notification.severity.as_str().to_owned(),
                    status: status.to_owned(),
                    attempted_at: now,
                    delivered_at: (status == "sent").then_some(now),
                    error,
                },
            )
            .await?;
            let mut tx = scope.begin(self.ctx.pool()).await?;
            repo::record_channel_attempt(&mut tx, channel.id, status == "sent", now).await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
        }
        Ok(())
    }

    /// Write one delivery row on its own short transaction.
    async fn log(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        new: &repo::NewDelivery,
    ) -> Result<(), NotificationError> {
        let mut tx = scope.begin(self.ctx.pool()).await?;
        repo::insert_delivery(&mut tx, workspace, new).await?;
        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(())
    }

    /// Deliver through one configured channel.
    ///
    /// The error arm is the structured `jsonb` that goes into
    /// `notification_delivery.error`, not a message: "which channel has been
    /// failing since Tuesday, and with what" has to be a query.
    ///
    /// # This return value is tenant-visible
    ///
    /// Every `Err` here is stored verbatim in `notification_delivery.error` by
    /// [`Self::log`] and by `send_test`, and `v1/notifications.rs:171` serialises
    /// that column into `DeliveryView.error` for any principal holding
    /// `Permission::WorkspaceRead` — which `rbac_matrix` grants to `Viewer`,
    /// i.e. **every workspace role**. Treat anything put in it as a response
    /// body. See [`storage_failure`] for the two arms that carry a `DbError`.
    async fn deliver_to_channel(
        &self,
        workspace: WorkspaceId,
        channel: &repo::NotificationChannelRow,
        notification: &Notification,
        scope: Option<&WorkspaceScope>,
    ) -> Result<(), serde_json::Value> {
        match channel.kind.as_str() {
            "email" => {
                let recipients = email_recipients(&channel.config);
                if recipients.is_empty() {
                    return Err(json!({
                        "code": "no_recipients",
                        "message": "this email channel's config names no `to` addresses",
                    }));
                }
                for address in &recipients {
                    self.send_mail(address, address, &notification.subject, &notification.body)
                        .await?;
                }
                Ok(())
            }
            "webhook" => {
                self.post_webhook(workspace, channel, notification, scope)
                    .await
            }
            other => Err(json!({
                "code": "unimplemented_kind",
                "message": format!("`{other}` channels have no transport in this build"),
            })),
        }
    }

    /// POST one notification to a workspace-configured URL, through the guard.
    async fn post_webhook(
        &self,
        workspace: WorkspaceId,
        channel: &repo::NotificationChannelRow,
        notification: &Notification,
        scope: Option<&WorkspaceScope>,
    ) -> Result<(), serde_json::Value> {
        if self.ctx.config().egress.offline_mode {
            return Err(json!({
                "code": "offline_mode",
                "message": "TP_OFFLINE_MODE is on; outbound notifications are disabled",
            }));
        }
        let Some(raw) = channel
            .config
            .get("url")
            .and_then(serde_json::Value::as_str)
        else {
            return Err(json!({
                "code": "no_url",
                "message": "this webhook channel's config has no `url`",
            }));
        };
        let url = url::Url::parse(raw)
            .map_err(|error| json!({ "code": "bad_url", "message": error.to_string() }))?;

        let guard = egress_guard(self.ctx.config()).map_err(
            |error| json!({ "code": "egress_unavailable", "message": error.to_string() }),
        )?;
        // Resolve, validate every answer, and pin. `http_client` performs the
        // whole path; the client it hands back cannot re-resolve, and redirects
        // are disabled on it — following one would skip every check above.
        let client = guard
            .http_client(Purpose::Integration, &url)
            .await
            .map_err(|error| json!({ "code": "egress_blocked", "message": error.to_string() }))?;

        let payload = json!({
            "object": "notification",
            "event": notification.event,
            "severity": notification.severity.as_str(),
            "subject": notification.subject,
            "body": notification.body,
            "incident_id": notification.incident_id,
            "workspace_id": workspace,
            "occurred_at": self.ctx.now(),
            "data": notification.data,
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|error| json!({ "code": "serialize_failed", "message": error.to_string() }))?;

        let mut request = client
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json");

        // The signing secret is optional. When present it signs
        // `"{timestamp}.{body}"` — the same construction the outbound webhook
        // surface uses, so a receiver that already verifies one verifies both.
        if let (Some(keyring), Some(scope)) = (self.ctx.keyring(), scope) {
            let secret = {
                let mut conn = scope
                    .acquire(self.ctx.pool())
                    .await
                    .map_err(|error| storage_failure("db_error", &error))?;
                repo::channel_credential(
                    &mut conn,
                    keyring,
                    channel.workspace_id.map(WorkspaceId::from_uuid),
                    channel.id,
                )
                .await
                .map_err(|error| storage_failure("credential_unreadable", &error))?
            };
            if let Some(secret) = secret {
                let timestamp = self.ctx.now().timestamp();
                let signature = sign(secret.as_bytes(), timestamp, &body);
                request = request
                    .header("Outhey-Timestamp", timestamp.to_string())
                    .header("Outhey-Signature", format!("v1={signature}"));
            }
        }

        let response =
            request.body(body).send().await.map_err(
                |error| json!({ "code": "request_failed", "message": error.to_string() }),
            )?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let snippet: String = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(SNIPPET_CHARS)
            .collect();
        Err(json!({
            "code": "http_status",
            "status": status.as_u16(),
            "message": format!("the receiver answered {}", status.as_u16()),
            "response_snippet": snippet,
        }))
    }

    /// Account mail uses the instance transport, never a campaign mailbox.
    #[must_use]
    pub fn mail_configured(&self) -> bool {
        let config = self.ctx.config();
        !config.egress.offline_mode
            && (cloudflare::Mailer::configured().is_some()
                || (config.mail.smtp_host.is_some() && config.mail.from_address.is_some()))
    }

    /// No caller may expose provider errors or addresses to a public client.
    pub async fn send_mail(
        &self,
        address: &str,
        name: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), serde_json::Value> {
        if self.ctx.config().egress.offline_mode {
            return Err(json!({"code": "offline", "message": "The server is offline."}));
        }
        let config = &self.ctx.config().mail;
        if let Some(mailer) = cloudflare::Mailer::configured() {
            return mailer
                .send(
                    address,
                    subject,
                    body,
                    config.from_address.as_deref(),
                    config.reply_to.as_deref(),
                )
                .await;
        }
        self.send_smtp(address, name, subject, body).await
    }

    async fn send_smtp(
        &self,
        address: &str,
        name: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), serde_json::Value> {
        let config = &self.ctx.config().mail;
        if !config.is_configured() {
            return Err(json!({
                "code": "no_mail_transport",
                "message": "this instance has no transactional SMTP configured, so notification \
                            email cannot be sent. Set TP_SMTP_HOST and TP_MAIL_FROM.",
            }));
        }
        let Some(from_address) = config.from_address.clone() else {
            return Err(json!({
                "code": "no_mail_from",
                "message": "TP_MAIL_FROM is not set",
            }));
        };
        let Some(host) = config.smtp_host.clone() else {
            // `TP_SMTP_URL` is accepted by the configuration loader as a
            // one-line alternative, but nothing in this build decomposes it into
            // a host and a port. Saying so is better than connecting to the
            // wrong place.
            return Err(json!({
                "code": "smtp_url_unsupported",
                "message": "notification email needs the discrete TP_SMTP_HOST/TP_SMTP_PORT form; \
                            the one-line TP_SMTP_URL is not decomposed by this build.",
            }));
        };

        let security = match config.smtp_tls.as_str() {
            "implicit" => Security::ImplicitTls,
            "none" => Security::Plaintext,
            _ => Security::StartTls,
        };
        let endpoint = SmtpEndpoint {
            host,
            port: config.smtp_port,
            security,
            ehlo_name: None,
            timeout: std::time::Duration::from_secs(30),
        };
        let credentials = match (
            config.smtp_username.clone(),
            config
                .smtp_password
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
        ) {
            (Some(username), Some(password)) => {
                tp_mail::smtp::auth::password(username, password.to_owned())
            }
            _ => SmtpCredentials::None,
        };

        let guard = egress_guard(self.ctx.config()).map_err(
            |error| json!({ "code": "egress_unavailable", "message": error.to_string() }),
        )?;
        let tls = mail_tls(self.ctx.config())
            .await
            .map_err(|error| json!({ "code": "tls_unavailable", "message": error.to_string() }))?;
        let transport = SmtpTransport::new(guard, tls, Arc::clone(self.ctx.clock()));

        let domain = from_address
            .split_once('@')
            .map_or("localhost", |(_, domain)| domain);
        let message = OutboundMessage {
            message_id: mint_message_id(domain),
            from: Some(Mailbox::named(
                config
                    .from_name
                    .clone()
                    .unwrap_or_else(|| "Outhey".to_owned()),
                from_address.clone(),
            )),
            to: vec![Mailbox::named(name.to_owned(), address.to_owned())],
            subject: subject.to_owned(),
            text_body: Some(body.to_owned()),
            // Deliberately no HTML alternative. An operational alert that
            // renders differently in two clients is an alert somebody misreads,
            // and there is nothing here that formatting improves.
            headers: vec![("Auto-Submitted".to_owned(), "auto-generated".to_owned())],
            ..OutboundMessage::default()
        };
        let raw = message
            .build()
            .map_err(|error| json!({ "code": "build_failed", "message": error.to_string() }))?;

        let envelope = envelope_for(&from_address, address)?;
        let mut connection = transport
            .connect(&endpoint, &credentials)
            .await
            .map_err(|failure| {
                json!({ "code": "smtp_connect_failed", "message": failure.error.to_string() })
            })?;
        let outcome = connection
            .send(&envelope, &raw)
            .await
            .map_err(|error| json!({ "code": "smtp_send_failed", "message": error.to_string() }));
        let _ = connection.finish().await;

        let outcome = outcome?;
        if outcome.accepted {
            Ok(())
        } else {
            Err(json!({
                "code": "smtp_rejected",
                "status": outcome.code,
                "message": outcome.message,
            }))
        }
    }

    /// Refuse a channel kind this build cannot deliver to.
    fn check_kind(kind: &str) -> Result<(), NotificationError> {
        if DELIVERABLE_KINDS.contains(&kind) {
            return Ok(());
        }
        if UNIMPLEMENTED_KINDS.contains(&kind) {
            return Err(NotificationError::UnimplementedKind {
                kind: kind.to_owned(),
            });
        }
        Err(NotificationError::Domain(DomainError::field(
            "/kind",
            "invalid_enum_value",
            format!(
                "`{kind}` is not a notification channel kind. Deliverable on this instance: {}",
                DELIVERABLE_KINDS.join(", ")
            ),
        )))
    }

    /// Refuse a webhook URL the egress guard would not connect to.
    fn check_webhook_url(&self, config: &serde_json::Value) -> Result<(), NotificationError> {
        let Some(raw) = config.get("url").and_then(serde_json::Value::as_str) else {
            return Err(NotificationError::Domain(DomainError::field(
                "/config/url",
                "required",
                "a webhook channel needs a `url`",
            )));
        };
        let url = url::Url::parse(raw).map_err(|error| {
            DomainError::field("/config/url", "invalid_format", error.to_string())
        })?;
        let guard = egress_guard(self.ctx.config())?;
        guard.check_url(Purpose::Integration, &url)?;
        Ok(())
    }
}

/// The `notification_delivery.error` payload for a persistence failure.
///
/// # This is a tenant-visible sink for `DbError`, and it was not on anyone's map
///
/// Three separate leak audits enumerated the places database error text reaches
/// a client. All three named `job.last_error` and the RFC 9457 problem document;
/// none named this one. It was found by tracing every `Option<String>`/
/// `Option<Value>` error field in `tp-api/src/v1/` back to its writer rather
/// than by starting from the sinks somebody already knew about.
///
/// The route is four hops and no single file shows it:
///
/// ```text
/// scope.acquire(pool)                     -> Err(tp_db::DbError)
///   post_webhook                          -> Err(json!{ code, message })
///   deliver_to_channel                    -> Err(the same json)
///   notify_channels / send_test           -> NewDelivery.error
///   repo::insert_delivery                 -> notification_delivery.error
///   v1/notifications.rs:171 DeliveryView  -> the response body
/// ```
///
/// and the last hop is guarded by `Permission::WorkspaceRead`, which `Viewer`
/// holds — so this is *wider* than `job.last_error`'s `Permission::JobRead`.
///
/// **It is safe today, and it is safe for exactly one reason:** no `DbError`
/// variant's `Display` carries server-written text. That invariant is asserted
/// across the whole type by
/// `tp_db::error::tests::every_db_error_variant_is_classified_for_server_text`,
/// whose `match` is exhaustive so a new variant cannot slip past it. This
/// function exists so the dependency is named at the sink instead of being a
/// property somebody has to rediscover, and so the test below pins it.
///
/// The `DbError` is rendered through `Display`, **not** `Debug`. `DbError`
/// derives `Debug`, so `{:?}` prints the wrapped `sqlx::Error`'s own `Debug` —
/// and for the variant that matters, `sqlx::Error::Database`, that is the
/// `PgDatabaseError` struct with its `message` field in it. `tp-db`'s
/// `the_sql_variant_never_leaks_its_detail_through_display` makes the same
/// distinction and is explicit that the guarantee is about `Display` alone. A
/// `{:?}` added here later for convenience would therefore be a leak, which is
/// why this renders through a named function instead of inline at two call
/// sites.
fn storage_failure(code: &'static str, error: &tp_db::DbError) -> serde_json::Value {
    json!({ "code": code, "message": error.to_string() })
}

/// The addresses an email channel's config names.
fn email_recipients(config: &serde_json::Value) -> Vec<String> {
    config
        .get("to")
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// An email channel must name at least one address, and each must parse.
fn check_email_config(config: &serde_json::Value) -> Result<(), NotificationError> {
    let recipients = email_recipients(config);
    if recipients.is_empty() {
        return Err(NotificationError::Domain(DomainError::field(
            "/config/to",
            "required",
            "an email channel needs at least one address in `to`",
        )));
    }
    let mut errors = tp_domain::error::ValidationErrors::new();
    for address in &recipients {
        if tp_domain::validate::email_addr::EmailAddress::parse(address).is_err() {
            errors.field(
                "/config/to",
                "invalid_format",
                format!("`{address}` is not an email address"),
            );
        }
    }
    errors.into_result().map_err(NotificationError::Domain)
}

/// Field checks for a policy patch.
///
/// The timezone is checked here rather than left to the database: `text` will
/// store anything, and a zone nobody can parse means quiet hours silently stop
/// applying — a setting that looks configured and does nothing.
fn validate_policy(patch: &repo::PolicyPatch) -> Result<(), NotificationError> {
    let mut errors = tp_domain::error::ValidationErrors::new();
    if let Some(severity) = patch.min_severity.as_deref()
        && Severity::parse(severity).is_none()
    {
        errors.field(
            "/min_severity",
            "invalid_enum_value",
            "must be `info`, `warning` or `critical`",
        );
    }
    if let Some(cadence) = patch.digest_cadence.as_deref()
        && Cadence::parse(cadence).is_none()
    {
        errors.field(
            "/digest_cadence",
            "invalid_enum_value",
            "must be `off`, `hourly` or `daily`",
        );
    }
    if let Some(zone) = patch.quiet_hours_tz.as_deref()
        && zone.parse::<Tz>().is_err()
    {
        errors.field(
            "/quiet_hours_tz",
            "invalid_enum_value",
            format!("`{zone}` is not an IANA timezone"),
        );
    }
    if let Some(channels) = patch.channels_enabled.as_ref() {
        for channel in channels {
            let known = channel == "in_app"
                || DELIVERABLE_KINDS.iter().any(|kind| kind == channel)
                || UNIMPLEMENTED_KINDS.iter().any(|kind| kind == channel);
            if !known {
                errors.field(
                    "/channels_enabled",
                    "invalid_enum_value",
                    format!("`{channel}` is not a notification channel kind"),
                );
            }
        }
    }
    errors.into_result().map_err(NotificationError::Domain)
}

/// Build the SMTP envelope, reporting a bad address rather than panicking.
fn envelope_for(
    from: &str,
    to: &str,
) -> Result<tp_mail::lettre::address::Envelope, serde_json::Value> {
    use tp_mail::lettre::Address;

    let sender = from
        .parse::<Address>()
        .map_err(|error| json!({ "code": "bad_from_address", "message": error.to_string() }))?;
    let recipient = to
        .parse::<Address>()
        .map_err(|error| json!({ "code": "bad_to_address", "message": error.to_string() }))?;
    tp_mail::lettre::address::Envelope::new(Some(sender), vec![recipient])
        .map_err(|error| json!({ "code": "bad_envelope", "message": error.to_string() }))
}

/// HMAC-SHA256 over `"{timestamp}.{body}"`, hex-encoded.
///
/// The same construction as the outbound webhook signature, so a receiver that
/// already verifies one verifies both. `new_from_slice` is fallible only for
/// key lengths HMAC cannot take, and HMAC accepts every length — the error arm
/// is unreachable, and falls back to a construction still keyed by the same
/// secret rather than to a fixed value anyone could forge.
fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    use hmac::{Hmac, Mac as _};
    use sha2::{Digest as _, Sha256};

    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    if let Ok(mut mac) = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(secret) {
        mac.update(&signed);
        hex::encode(mac.finalize().into_bytes())
    } else {
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(&signed);
        hex::encode(hasher.finalize())
    }
}

// ── Incidents ───────────────────────────────────────────────────────────────

/// The operational surface over `incident`.
///
/// Separate from the analytics feed, which reads the same table and answers a
/// different question: analytics asks "how often did this fire", this asks
/// "why has sending stopped and what do I do about it".
#[derive(Debug, Clone)]
pub struct IncidentService {
    ctx: AppCtx,
}

/// One incident with the rule as it stands today alongside the rule as it read
/// when it fired.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IncidentDetail {
    /// The incident, including its frozen evidence.
    pub incident: incident_repo::IncidentRow,
    /// The rule's **current** settings, when the rule still exists.
    ///
    /// Present alongside the frozen snapshot rather than instead of it: the
    /// case that matters is somebody editing a threshold after the pause and
    /// then being unable to reconcile the numbers.
    pub current_rule: Option<incident_repo::CurrentRuleRow>,
}

impl IncidentService {
    /// Build over the application context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// A page of incidents.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &incident_repo::IncidentFilter,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<incident_repo::IncidentRow>, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(incident_repo::list(&mut conn, workspace, filter, after, limit).await?)
    }

    /// One incident, with the evidence that justified the automatic action.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: IncidentId,
    ) -> Result<IncidentDetail, NotificationError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let incident = incident_repo::get(&mut conn, workspace, id).await?;
        let current_rule = incident_repo::current_rule(&mut conn, workspace, id).await?;
        Ok(IncidentDetail {
            incident,
            current_rule,
        })
    }

    /// Acknowledge an incident: a human has seen it.
    ///
    /// Deliberately does **not** free the (rule, scope) pair to fire again —
    /// `incident_open_uk` counts `acknowledged` as live. Only resolution does.
    pub async fn acknowledge(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: IncidentId,
        by: UserId,
    ) -> Result<incident_repo::IncidentRow, NotificationError> {
        let now = self.ctx.now();
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let updated = incident_repo::acknowledge(&mut tx, workspace, id, by, now).await?;
        let exists = match updated {
            Some(_) => true,
            None => incident_repo::exists(&mut tx, workspace, id).await?,
        };
        tx.commit().await.map_err(tp_db::DbError::from)?;
        match (updated, exists) {
            (Some(row), _) => Ok(row),
            (None, true) => Err(NotificationError::Conflict(
                "only an open incident can be acknowledged".to_owned(),
            )),
            (None, false) => Err(NotificationError::NotFound),
        }
    }

    /// Resolve an incident by hand, recording the resume decision.
    ///
    /// `full_rate` needs a reason of at least ten characters. The schema
    /// enforces it too; this is where the caller gets a `422` naming the field
    /// instead of a check-constraint violation.
    pub async fn resolve(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: IncidentId,
        by: UserId,
        resume: incident_repo::ResumeMode,
        reason: Option<&str>,
    ) -> Result<incident_repo::IncidentRow, NotificationError> {
        if resume.requires_reason() && reason.is_none_or(|text| text.trim().chars().count() < 10) {
            return Err(NotificationError::Domain(DomainError::field(
                "/resume_reason",
                "required",
                "resuming at full rate needs a written reason of at least 10 characters",
            )));
        }
        let now = self.ctx.now();
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let updated =
            incident_repo::resolve(&mut tx, workspace, id, by, resume, reason, now).await?;
        let exists = match updated {
            Some(_) => true,
            None => incident_repo::exists(&mut tx, workspace, id).await?,
        };
        tx.commit().await.map_err(tp_db::DbError::from)?;
        match (updated, exists) {
            (Some(row), _) => Ok(row),
            (None, true) => Err(NotificationError::Conflict(
                "this incident is already resolved or expired".to_owned(),
            )),
            (None, false) => Err(NotificationError::NotFound),
        }
    }
}

/// Render an incident as the notification an operator reads.
///
/// Every number in the body comes from the stored evidence. Nothing is
/// recomputed, nothing is estimated, and no figure appears that the incident
/// row does not carry — an alert that rounds a rate is an alert that disagrees
/// with the dashboard.
#[must_use]
pub fn incident_notification(incident: &incident_repo::IncidentRow) -> Notification {
    let severity = Severity::parse(&incident.severity).unwrap_or(Severity::Warning);
    let action = if incident.action_taken == "none" {
        "No automatic action was taken.".to_owned()
    } else {
        format!("Automatic action taken: {}.", incident.action_taken)
    };
    let measured = match (incident.triggered_value, incident.threshold_value) {
        (Some(value), Some(threshold)) => {
            format!("Measured {value} against a threshold of {threshold}")
        }
        (Some(value), None) => format!("Measured {value}"),
        _ => "No value was recorded on this incident".to_owned(),
    };
    let sample = incident
        .sample_size
        .map_or_else(String::new, |n| format!(" over {n} observations"));

    Notification {
        event: "incident_opened".to_owned(),
        subject: format!(
            "[{}] {} on {} {}",
            incident.severity, incident.code, incident.scope_kind, incident.scope_id
        ),
        body: format!(
            "{code} fired on {kind} {id}.\n\n{measured}{sample}.\n\n{action}\n\nOpened at \
             {opened}. The full evidence snapshot is on the incident.",
            code = incident.code,
            kind = incident.scope_kind,
            id = incident.scope_id,
            opened = incident.opened_at.to_rfc3339(),
        ),
        severity,
        incident_id: Some(IncidentId::from_uuid(incident.id)),
        data: json!({
            "incident_id": incident.id,
            "code": incident.code,
            "scope_kind": incident.scope_kind,
            "scope_id": incident.scope_id,
            "state": incident.state,
            "triggered_value": incident.triggered_value,
            "threshold_value": incident.threshold_value,
            "sample_size": incident.sample_size,
            "action_taken": incident.action_taken,
            "opened_at": incident.opened_at,
            "evidence": incident.evidence,
        }),
    }
}

/// Whether a digest is due for one person right now.
///
/// Two independent reasons a held batch becomes due, and both must be checked:
///
/// * **quiet hours ended** — the reason the item was held has gone away, so it
///   is owed immediately whatever the cadence says;
/// * **the cadence came round** — hourly at the top of every hour, daily at
///   `digest_send_at` in the person's zone.
///
/// `Cadence::Off` still delivers on the first reason. "Off" means "do not batch
/// me", not "throw away anything quiet hours held" — the second reading would
/// make a quiet-hours window a silent discard, which is the bug this whole
/// module exists to prevent.
#[must_use]
pub fn digest_is_due(
    policy: &EffectivePolicy,
    oldest_held: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    if !policy.is_quiet_at(now) && policy.quiet_hours.is_some() {
        return true;
    }
    match policy.cadence {
        Cadence::Off => !policy.is_quiet_at(now),
        Cadence::Hourly => {
            now.signed_duration_since(oldest_held)
                .num_minutes()
                .saturating_sub(60)
                >= 0
        }
        Cadence::Daily => {
            // Due once the local send time has passed and nothing has been sent
            // since the previous occurrence of it.
            let local_now = now.with_timezone(&policy.timezone);
            let send_today = local_now.date_naive().and_time(policy.digest_send_at);
            let Some(send_at) = policy
                .timezone
                .from_local_datetime(&send_today)
                .earliest()
                .map(|at| at.with_timezone(&Utc))
            else {
                // A send time that does not exist locally (the hour a DST jump
                // skips) would otherwise never come round. Fall back to the
                // 24-hour rule so the batch still goes out.
                return now.signed_duration_since(oldest_held).num_hours() >= 24;
            };
            now >= send_at && oldest_held < send_at
        }
    }
}

/// Render a batch of held notifications as one digest.
#[must_use]
pub fn digest_notification(
    items: &[repo::NotificationDeliveryRow],
    now: DateTime<Utc>,
) -> Notification {
    let severity = items
        .iter()
        .filter_map(|item| Severity::parse(&item.severity))
        .max()
        .unwrap_or(Severity::Info);
    let lines: Vec<String> = items
        .iter()
        .map(|item| {
            format!(
                "  [{}] {} — held since {}",
                item.severity,
                item.subject,
                item.attempted_at.to_rfc3339()
            )
        })
        .collect();
    let count = items.len();

    Notification {
        event: "notification_digest".to_owned(),
        subject: format!(
            "Outhey digest: {count} notification{} held during quiet hours",
            if count == 1 { "" } else { "s" }
        ),
        body: format!(
            "{count} notification{plural} {were} held while your quiet hours were in effect and \
             {are} delivered now.\n\n{lines}\n\nNothing was discarded. Each line above is a row \
             in the notification delivery log.",
            plural = if count == 1 { "" } else { "s" },
            were = if count == 1 { "was" } else { "were" },
            are = if count == 1 { "is" } else { "are" },
            lines = lines.join("\n"),
        ),
        severity,
        incident_id: None,
        data: json!({
            "held": count,
            "delivered_at": now,
            "items": items,
        }),
    }
}

/// The local calendar day a timestamp falls on, in `zone`.
///
/// Used by the daily cadence and exposed so a test can assert the boundary
/// rather than infer it.
#[must_use]
pub fn local_day(at: DateTime<Utc>, zone: Tz) -> (i32, u32, u32) {
    let local = at.with_timezone(&zone);
    (local.year(), local.month(), local.day())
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

    #[tokio::test]
    async fn campaign_and_notification_smtp_reject_the_same_invalid_ca_bundle_as_probes() {
        use crate::jobs::send_email::send::{SendError, SendExecutor};

        // A readable file with no certificates must prevent any network dial.
        let mut config = crate::AppConfig::for_tests();
        config.egress.offline_mode = true;
        config.egress.extra_ca_bundle =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"));
        config.mail.smtp_host = Some("localhost".into());
        config.mail.from_address = Some("sender@example.test".into());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/outhey")
            .expect("a lazy pool does not connect");
        let ctx = AppCtx::build(crate::CtxParts::new(
            pool,
            config,
            tokio_util::sync::CancellationToken::new(),
        ));
        let error = mail_tls(ctx.config())
            .await
            .expect_err("no PEM certificates");
        let reason = error.to_string();
        assert!(reason.contains("TP_EXTRA_CA_BUNDLE"));
        let campaign = SendExecutor::new(ctx.clone()).transport().await;
        assert!(matches!(campaign, Err(SendError::Configuration(detail)) if detail == reason));
        let notification = NotificationService::new(ctx)
            .send_smtp("receiver@example.test", "Test", "Subject", "Body")
            .await
            .expect_err("the bundle is invalid");
        assert_eq!(notification["code"], "tls_unavailable");
        assert_eq!(notification["message"], reason);
    }

    /// The sink test for `notification_delivery.error`.
    ///
    /// Pins the two things that make [`storage_failure`] safe, because they are
    /// separate and each one has failed somewhere in this codebase before:
    ///
    /// 1. it renders `Display` and never `Debug` — `Debug` walks `#[source]`
    ///    and `DbError::Sql`'s source is the raw `sqlx::Error`, message and all;
    /// 2. the `Display` it renders carries no server text — which is `tp-db`'s
    ///    invariant, re-asserted here at the sink so that breaking it fails
    ///    *twice*, once at the type and once at each place a tenant reads it.
    ///
    /// The `42501` case is the one that was measured leaking through the
    /// equivalent route in `job.last_error`, so it is the one driven here: a
    /// real classification, through the real `From<sqlx::Error>`, into the real
    /// sink function.
    #[test]
    fn the_notification_delivery_error_sink_renders_display_and_not_the_wrapped_source() {
        // `WorkerCrashed` is the one every unit test in this tree reaches for
        // because its own `Display` is distinctive and it needs no fake driver:
        // "attempted to communicate with a crashed background worker". It stands
        // in for the general shape — a `sqlx::Error` hanging off `DbError::Sql`
        // as a `#[source]`, whose text must stay behind `source()`.
        let inner = sqlx::Error::WorkerCrashed.to_string();
        let error = tp_db::DbError::Sql(sqlx::Error::WorkerCrashed);
        assert!(
            inner.contains("crashed background worker"),
            "premise of this test: the wrapped error has distinctive text of its own, so \
             finding it downstream means it travelled rather than coincided. Got {inner}"
        );

        let payload = storage_failure("db_error", &error);
        assert_eq!(
            payload["code"], "db_error",
            "the stable code is what a tenant groups failures by, and it is authored here"
        );
        let wire = payload.to_string();
        assert!(
            !wire.contains(&inner),
            "the wrapped error's own text reached `notification_delivery.error`, which \
             `v1/notifications.rs:171` serialises into `DeliveryView.error` for every \
             workspace role via `Permission::WorkspaceRead`. A `{{:?}}` here, or a \
             `source()` walk, is all it takes. Got {wire}"
        );
        assert!(
            wire.contains("database error"),
            "and the fixed prefix must survive: an operator reading the delivery log \
             needs to know the channel failed on storage rather than on the network. \
             Got {wire}"
        );
    }

    /// The other half of the sink's safety, and the half no type enforces.
    ///
    /// `storage_failure` is a verbatim passthrough of a `DbError`'s `Display`.
    /// That is only acceptable while **every** `DbError` `Display` is safe, which
    /// `tp_db::error::tests::every_db_error_variant_is_classified_for_server_text`
    /// asserts across the type with an exhaustive `match`. This test states the
    /// dependency at the sink so that a reader here does not have to take it on
    /// trust, and drives the two variants that most nearly break it: the one
    /// whose payload is its whole message, and the one built from a SQLSTATE.
    #[test]
    fn the_notification_delivery_error_sink_is_a_passthrough_of_a_type_level_invariant() {
        for error in [
            tp_db::DbError::Config("an authored literal"),
            tp_db::DbError::Serialization {
                sqlstate: "40001".to_owned(),
            },
        ] {
            let rendered = error.to_string();
            let wire = storage_failure("db_error", &error).to_string();
            assert!(
                wire.contains(&rendered),
                "this sink is a passthrough by design — the whole `Display` goes to the \
                 tenant. If that has changed, the type-level invariant is no longer what \
                 protects this field and the doc on `storage_failure` needs rewriting. \
                 Got {wire}"
            );
        }
    }

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("a literal timestamp")
            .with_timezone(&Utc)
    }

    fn time(h: u32, m: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(h, m, 0).expect("a literal time")
    }

    fn policy() -> EffectivePolicy {
        EffectivePolicy {
            user_id: UserId::new(),
            email: "ana@example.com".to_owned(),
            name: "Ana Rocha".to_owned(),
            min_severity: Severity::Warning,
            quiet_hours: Some((time(22, 0), time(7, 0))),
            timezone: Tz::Europe__Lisbon,
            cadence: Cadence::Daily,
            digest_send_at: time(8, 0),
            channels: vec!["in_app".to_owned(), "email".to_owned()],
            source: PolicySource::Workspace,
        }
    }

    #[test]
    fn a_window_that_wraps_midnight_is_still_one_window() {
        // 22:00–07:00 is the common case and it wraps. Written the naive way —
        // `now >= start && now < end` — it matches nothing at all, and quiet
        // hours silently stop applying.
        let (start, end) = (time(22, 0), time(7, 0));
        assert!(in_window(time(23, 30), start, end));
        assert!(in_window(time(3, 0), start, end));
        assert!(!in_window(time(12, 0), start, end));
        assert!(!in_window(time(7, 0), start, end), "the end is exclusive");
        assert!(in_window(time(22, 0), start, end), "the start is inclusive");
    }

    #[test]
    fn a_window_inside_one_day_does_not_wrap() {
        let (start, end) = (time(12, 0), time(14, 0));
        assert!(in_window(time(13, 0), start, end));
        assert!(!in_window(time(23, 0), start, end));
    }

    #[test]
    fn quiet_hours_are_read_in_the_policys_zone_not_utc() {
        // 23:30 UTC is 00:30 in Lisbon in summer — inside a 22:00–07:00 window.
        // Reading the window in UTC would let an alert through at half past
        // midnight, which is exactly what quiet hours exist to prevent.
        let policy = policy();
        assert!(policy.is_quiet_at(at("2026-08-06T23:30:00Z")));
        assert!(!policy.is_quiet_at(at("2026-08-06T12:00:00Z")));
    }

    #[test]
    fn critical_ignores_quiet_hours() {
        // `0125_notification.sql` states this beside the columns: "`critical`
        // ignores quiet hours by policy". Sending has stopped; a four-hour
        // delay on that is the outage.
        assert!(!Severity::Critical.respects_quiet_hours());
        assert!(Severity::Warning.respects_quiet_hours());
        assert!(Severity::Info.respects_quiet_hours());
    }

    #[test]
    fn severities_order_by_loudness_not_alphabetically() {
        // 'critical' sorts before 'warning' as text. A `min_severity` filter
        // built on the string comparison would deliver warnings and drop
        // criticals.
        assert!(Severity::Critical > Severity::Warning);
        assert!(Severity::Warning > Severity::Info);
    }

    #[test]
    fn a_policy_row_wins_outright_over_the_account_preference() {
        // The deferral rule. A workspace policy that clears quiet hours must
        // not silently re-inherit the instance-wide window — that would make
        // "turn quiet hours off for this client" do nothing.
        let row = repo::PolicyRecipientRow {
            user_id: Uuid::now_v7(),
            email: "ana@example.com".to_owned(),
            name: "Ana".to_owned(),
            timezone: "UTC".to_owned(),
            min_severity: Some("warning".to_owned()),
            quiet_hours_start: None,
            quiet_hours_end: None,
            quiet_hours_tz: Some("UTC".to_owned()),
            digest_cadence: Some("daily".to_owned()),
            digest_send_at: Some(time(8, 0)),
            channels_enabled: Some(vec!["email".to_owned()]),
            fallback_quiet_hours_start: Some(time(22, 0)),
            fallback_quiet_hours_end: Some(time(7, 0)),
        };
        let resolved = EffectivePolicy::resolve(&row);
        assert_eq!(resolved.quiet_hours, None);
        assert_eq!(resolved.source, PolicySource::Workspace);
    }

    #[test]
    fn the_account_preference_answers_when_there_is_no_policy_row() {
        let row = repo::PolicyRecipientRow {
            user_id: Uuid::now_v7(),
            email: "ana@example.com".to_owned(),
            name: "Ana".to_owned(),
            timezone: "Europe/Lisbon".to_owned(),
            min_severity: None,
            quiet_hours_start: None,
            quiet_hours_end: None,
            quiet_hours_tz: None,
            digest_cadence: None,
            digest_send_at: None,
            channels_enabled: None,
            fallback_quiet_hours_start: Some(time(22, 0)),
            fallback_quiet_hours_end: Some(time(7, 0)),
        };
        let resolved = EffectivePolicy::resolve(&row);
        assert_eq!(resolved.quiet_hours, Some((time(22, 0), time(7, 0))));
        assert_eq!(resolved.source, PolicySource::AccountPreference);
        // And the window is read in the account timezone, since no policy row
        // named one.
        assert_eq!(resolved.timezone, Tz::Europe__Lisbon);
    }

    #[test]
    fn a_member_with_no_configuration_at_all_is_still_a_recipient() {
        // The product must not get quieter the less it is configured.
        let row = repo::PolicyRecipientRow {
            user_id: Uuid::now_v7(),
            email: "new@example.com".to_owned(),
            name: "New".to_owned(),
            timezone: "UTC".to_owned(),
            min_severity: None,
            quiet_hours_start: None,
            quiet_hours_end: None,
            quiet_hours_tz: None,
            digest_cadence: None,
            digest_send_at: None,
            channels_enabled: None,
            fallback_quiet_hours_start: None,
            fallback_quiet_hours_end: None,
        };
        let resolved = EffectivePolicy::resolve(&row);
        assert_eq!(resolved.source, PolicySource::Default);
        assert!(resolved.accepts(Severity::Critical));
        assert!(resolved.accepts(Severity::Warning));
        assert!(!resolved.accepts(Severity::Info));
        assert_eq!(resolved.channels, vec!["in_app", "email"]);
    }

    #[test]
    fn an_unparseable_timezone_falls_back_rather_than_dropping_the_recipient() {
        let row = repo::PolicyRecipientRow {
            user_id: Uuid::now_v7(),
            email: "ana@example.com".to_owned(),
            name: "Ana".to_owned(),
            timezone: "Europe/Lisbon".to_owned(),
            min_severity: Some("info".to_owned()),
            quiet_hours_start: Some(time(22, 0)),
            quiet_hours_end: Some(time(7, 0)),
            quiet_hours_tz: Some("Mars/Olympus_Mons".to_owned()),
            digest_cadence: Some("daily".to_owned()),
            digest_send_at: Some(time(8, 0)),
            channels_enabled: Some(vec!["email".to_owned()]),
            fallback_quiet_hours_start: None,
            fallback_quiet_hours_end: None,
        };
        let resolved = EffectivePolicy::resolve(&row);
        assert_eq!(resolved.timezone, Tz::Europe__Lisbon);
    }

    #[test]
    fn quiet_hours_ending_makes_a_digest_due_even_when_the_cadence_is_off() {
        // "Off" means "do not batch me", not "discard anything quiet hours
        // held". Reading it the second way turns a quiet-hours window into
        // silent data loss.
        let mut policy = policy();
        policy.cadence = Cadence::Off;
        let held = at("2026-08-06T23:30:00Z");
        let after_window = at("2026-08-07T09:00:00Z");
        assert!(digest_is_due(&policy, held, after_window));
        let inside_window = at("2026-08-07T00:30:00Z");
        assert!(!digest_is_due(&policy, held, inside_window));
    }

    #[test]
    fn a_person_with_no_quiet_hours_is_never_holding_anything() {
        let mut policy = policy();
        policy.quiet_hours = None;
        assert!(!policy.is_quiet_at(at("2026-08-07T02:00:00Z")));
    }

    #[test]
    fn the_hourly_cadence_waits_an_hour_from_the_oldest_item() {
        let mut policy = policy();
        policy.cadence = Cadence::Hourly;
        policy.quiet_hours = None;
        let held = at("2026-08-07T10:00:00Z");
        assert!(!digest_is_due(&policy, held, at("2026-08-07T10:30:00Z")));
        assert!(digest_is_due(&policy, held, at("2026-08-07T11:05:00Z")));
    }

    #[test]
    fn a_digest_carries_the_loudest_severity_in_the_batch() {
        let rows = vec![
            delivery_row("info", "A quiet thing"),
            delivery_row("critical", "Sending stopped"),
            delivery_row("warning", "Something degrading"),
        ];
        let digest = digest_notification(&rows, at("2026-08-07T08:00:00Z"));
        assert_eq!(digest.severity, Severity::Critical);
        assert!(digest.body.contains("Sending stopped"));
        assert!(
            digest.body.contains("Nothing was discarded"),
            "the digest must say plainly that held is not dropped"
        );
    }

    #[test]
    fn a_digest_of_one_reads_as_singular() {
        let digest = digest_notification(
            &[delivery_row("warning", "One thing")],
            at("2026-08-07T08:00:00Z"),
        );
        assert!(digest.subject.contains("1 notification held"));
        assert!(!digest.subject.contains("notifications"));
    }

    #[test]
    fn the_deliverable_and_unimplemented_kinds_partition_the_schemas_list() {
        // `0125_notification.sql` allows seven kinds. `in_app` is not a channel
        // — it is a delivery row with no endpoint — so the other six must be
        // accounted for exactly once between the two lists. A kind in neither
        // is a channel an operator can create and nothing will ever fire.
        let mut all: Vec<&str> = DELIVERABLE_KINDS
            .iter()
            .chain(UNIMPLEMENTED_KINDS.iter())
            .copied()
            .collect();
        all.sort_unstable();
        assert_eq!(
            all,
            [
                "email",
                "prometheus",
                "slack",
                "teams",
                "web_push",
                "webhook"
            ]
        );
    }

    #[test]
    fn an_email_channel_with_no_addresses_is_refused_at_write_time() {
        let error = check_email_config(&json!({}))
            .expect_err("an email channel that names nobody must not be stored");
        assert!(matches!(error, NotificationError::Domain(_)));
    }

    #[test]
    fn an_email_channel_with_a_bad_address_is_refused() {
        let error = check_email_config(&json!({ "to": ["not-an-address"] }))
            .expect_err("an unparseable address must not be stored");
        assert!(matches!(error, NotificationError::Domain(_)));
    }

    #[test]
    fn an_email_channel_with_good_addresses_is_accepted() {
        check_email_config(&json!({ "to": ["ops@example.com", "oncall@example.com"] }))
            .expect("two valid addresses");
    }

    #[test]
    fn a_policy_patch_with_an_unknown_timezone_is_refused() {
        // `quiet_hours_tz` is plain `text` in the schema, so the database will
        // take anything. A zone nobody can parse means quiet hours silently
        // stop applying: a setting that looks configured and does nothing.
        let patch = repo::PolicyPatch {
            quiet_hours_tz: Some("Middle/Earth".to_owned()),
            ..repo::PolicyPatch::default()
        };
        assert!(validate_policy(&patch).is_err());
    }

    #[test]
    fn a_policy_patch_with_a_real_timezone_is_accepted() {
        let patch = repo::PolicyPatch {
            quiet_hours_tz: Some("America/Sao_Paulo".to_owned()),
            digest_cadence: Some("hourly".to_owned()),
            min_severity: Some("critical".to_owned()),
            channels_enabled: Some(vec!["in_app".to_owned(), "webhook".to_owned()]),
            ..repo::PolicyPatch::default()
        };
        validate_policy(&patch).expect("every field is valid");
    }

    #[test]
    fn the_signature_is_stable_and_covers_the_timestamp() {
        // A signature that did not cover the timestamp would let a captured
        // delivery be replayed forever.
        let one = sign(b"secret", 1_700_000_000, b"{}");
        let two = sign(b"secret", 1_700_000_001, b"{}");
        assert_ne!(one, two);
        assert_eq!(one, sign(b"secret", 1_700_000_000, b"{}"));
        assert_eq!(one.len(), 64, "hex-encoded SHA-256");
    }

    #[test]
    fn an_incident_notification_quotes_the_stored_evidence_and_invents_nothing() {
        let incident = incident_row();
        let notification = incident_notification(&incident);
        assert_eq!(notification.severity, Severity::Critical);
        assert!(notification.subject.contains("BOUNCE-CAMPAIGN"));
        assert!(
            notification
                .body
                .contains("Automatic action taken: pause_campaign"),
            "an operator must learn what was done, not only that something was"
        );
        assert!(notification.body.contains("0.041"));
        assert!(notification.body.contains("0.040"));
        assert!(notification.body.contains("over 240 observations"));
        assert_eq!(notification.data["evidence"], incident.evidence);
    }

    #[test]
    fn an_incident_with_no_measured_value_says_so_rather_than_printing_zero() {
        // Fabricating a `0` here would be a metric this product did not
        // measure, rendered as if it had.
        let mut incident = incident_row();
        incident.triggered_value = None;
        incident.threshold_value = None;
        incident.sample_size = None;
        let notification = incident_notification(&incident);
        assert!(notification.body.contains("No value was recorded"));
        assert!(!notification.body.contains(" 0 "));
    }

    #[test]
    fn an_incident_that_took_no_action_says_that_plainly() {
        let mut incident = incident_row();
        incident.action_taken = "none".to_owned();
        let notification = incident_notification(&incident);
        assert!(notification.body.contains("No automatic action was taken"));
    }

    fn delivery_row(severity: &str, subject: &str) -> repo::NotificationDeliveryRow {
        repo::NotificationDeliveryRow {
            id: Uuid::now_v7(),
            workspace_id: Some(Uuid::now_v7()),
            channel_id: None,
            user_id: Some(Uuid::now_v7()),
            incident_id: None,
            kind: "email".to_owned(),
            subject: subject.to_owned(),
            severity: severity.to_owned(),
            status: "suppressed_quiet_hours".to_owned(),
            attempted_at: at("2026-08-06T23:30:00Z"),
            delivered_at: None,
            error: None,
            created_at: at("2026-08-06T23:30:00Z"),
        }
    }

    fn incident_row() -> incident_repo::IncidentRow {
        use std::str::FromStr as _;
        incident_repo::IncidentRow {
            id: Uuid::now_v7(),
            protection_rule_id: Uuid::now_v7(),
            code: "BOUNCE-CAMPAIGN".to_owned(),
            scope_kind: "campaign".to_owned(),
            scope_id: "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10".to_owned(),
            severity: "critical".to_owned(),
            state: "open".to_owned(),
            opened_at: at("2026-08-07T09:12:00Z"),
            triggered_value: rust_decimal::Decimal::from_str("0.041").ok(),
            threshold_value: rust_decimal::Decimal::from_str("0.040").ok(),
            sample_size: Some(240),
            evidence: json!({ "window": "attempts", "window_size": 200 }),
            action_taken: "pause_campaign".to_owned(),
            action_at: Some(at("2026-08-07T09:12:00Z")),
            acknowledged_by: None,
            acknowledged_at: None,
            resolved_at: None,
            resolution: None,
            resume_mode: None,
            resume_reason: None,
            resume_by: None,
            resume_at: None,
            cooldown_until: None,
        }
    }
}
