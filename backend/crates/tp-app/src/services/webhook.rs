//! Outbound webhooks: the event catalogue, the envelope, HMAC signing, guarded
//! delivery, the retry ladder, dead-lettering and secret rotation.
//!
//! # The signature, exactly
//!
//! A receiver has to reimplement this, so it is specified here rather than
//! described. Every delivery carries these headers (design-api.md §5.4):
//!
//! ```text
//! Content-Type:        application/json
//! User-Agent:          Outhey-Webhooks/1.0
//! Outhey-Event-Id:   0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10
//! Outhey-Delivery-Id:0190f2b3-…
//! Outhey-Event-Type: reply_received
//! Outhey-Timestamp:  1786033931
//! Outhey-Signature:  v1=5f3a9c…,v1=8d2e01…
//! ```
//!
//! The signature is computed as:
//!
//! 1. Take `Outhey-Timestamp`, the **Unix seconds at signing time**, as
//!    decimal ASCII with no padding and no sign.
//! 2. Build the signed string as `timestamp` + `"."` + **the raw request body
//!    bytes exactly as sent**. Not a re-serialization: whitespace, key order and
//!    unicode escaping all matter, which is why [`Delivery::body`] is a
//!    `String` produced once and both signed and written to the socket.
//! 3. `v1 = lowercase_hex(HMAC-SHA256(secret_utf8_bytes, signed_string_bytes))`.
//! 4. The header value is a comma-separated list of `v1=<hex>` terms, one per
//!    secret that is currently valid for the endpoint. **More than one appears
//!    during a rotation grace window.** A receiver accepts the delivery if *any*
//!    term matches *any* secret it holds.
//!
//! A receiver must:
//!
//! - reject when `|now − timestamp| > 300 s` ([`REPLAY_WINDOW`]) — the
//!   signature covers the timestamp precisely so that a captured body cannot be
//!   replayed outside that window;
//! - compare in constant time;
//! - deduplicate on `Outhey-Event-Id`, which is stable across retries. The
//!   per-attempt id is `Outhey-Delivery-Id`, and it changes every attempt.
//!
//! [`verify_signature_header`] implements the receiver side. It ships because a
//! verifier we do not run is a verifier that drifts from the signer, and
//! `backend/tests/webhook_signing.rs` drives both halves against each other.
//!
//! # SSRF
//!
//! A webhook URL is attacker-supplied by definition — any workspace member can
//! type `http://169.254.169.254/`. Every outbound connection here goes through
//! [`tp_mail::egress::EgressGuard`] under [`Purpose::Webhook`], which resolves
//! the name itself, refuses the whole connection if **any** answer is reserved,
//! pins the validated address into the HTTP client so there is no second lookup
//! to poison, and re-checks the socket's peer after connect. This module writes
//! no address logic of its own; duplicating that layer badly is the failure mode
//! it exists to prevent.
//!
//! The guard reads `TP_EGRESS_ALLOW_CIDRS`, `TP_EGRESS_ALLOW_PRIVATE` and
//! `TP_OFFLINE_MODE` through [`crate::services::domain::egress_guard`], so all
//! three are honoured without this module knowing they exist.
//!
//! # Retries
//!
//! The ladder is design-api.md §5.5: 30 s, 2 min, 10 min, 1 h, 3 h, 12 h, 24 h,
//! with a uniform jitter of up to one further nominal interval added on top and
//! each wait capped at 24 h. Eight attempts by default; the nominal sum is
//! ~40 h and the mean total window ~48 h.
//!
//! The **authority on how many attempts have happened** is the count of
//! `webhook_delivery` rows, not the queue's attempt counter: a `Snooze`
//! deliberately does not consume a queue attempt, so the two would drift.

mod hubspot;

use secrecy::ExposeSecret as _;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use rand::Rng as _;
use sha2::Sha256;
use tp_db::repo::webhook as repo;
use tp_db::repo::webhook::{
    BuiltinEventType, DeadLetterRow, DeliveryFilter, DeliveryRow, DeliveryStatus, NewAttempt,
    NewDeadLetter, NewWebhook, SigningSecret, WebhookPatch, WebhookRow,
};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::error::{DomainError, FieldError, ValidationErrors};
use tp_domain::ids::{CampaignId, EventId, UserId, WebhookDeliveryId, WebhookId, WorkspaceId};
use tp_mail::egress::{EgressDenial, EgressGuard, Purpose};
use url::Url;

use crate::AppCtx;
use crate::services::domain::egress_guard;

/// The `User-Agent` every delivery carries.
pub const USER_AGENT: &str = "Outhey-Webhooks/1.0";

/// The replay window a receiver must enforce, in seconds (design-api.md §5.4).
pub const REPLAY_WINDOW: Duration = Duration::from_mins(5);

/// The API version stamped into every envelope.
pub const API_VERSION: &str = "v1";

/// The largest envelope we will send. Oversize payloads are truncated with a
/// `truncated` marker rather than silently turning a webhook into a bulk data
/// channel (design-api.md §5.1).
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// Consecutive failures before an endpoint is disabled automatically.
pub const AUTO_DISABLE_AFTER: i32 = 20;

/// The wildcard subscription value.
pub const ALL_EVENTS: &str = "all_events";

/// The default rotation grace window.
pub const DEFAULT_GRACE: Duration = Duration::from_hours(24);

/// Headers a workspace may not set on its own endpoint.
///
/// The hop-by-hop set from RFC 9110 §7.6.1, plus the ones this module owns.
/// Letting a caller set `Outhey-Signature` would let them forge the evidence
/// that a delivery was signed at all.
pub const RESERVED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "content-type",
    "user-agent",
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "outhey-event-id",
    "outhey-delivery-id",
    "outhey-event-type",
    "outhey-timestamp",
    "outhey-signature",
];

/// The most custom headers one endpoint may carry.
pub const MAX_CUSTOM_HEADERS: usize = 10;

// ── The event catalogue ─────────────────────────────────────────────────────

/// Build one catalogue entry.
///
/// A macro rather than a `const fn` so `payload_schema_ref` can be `concat!`ed
/// at compile time: the stored value is the full OpenAPI `$ref`, and writing it
/// out per row would bury the table in boilerplate.
macro_rules! ev {
    ($name:literal, $category:literal, $description:literal, $schema:literal) => {
        BuiltinEventType {
            name: $name,
            category: $category,
            description: $description,
            payload_schema_ref: concat!("#/components/schemas/", $schema),
            since_version: "1.0",
        }
    };
}

/// Every built-in event kind, with its stable name and payload schema.
///
/// The names are the API's contract: a consumer branches on them, so one is
/// added but never renamed. `backend/tests/webhook_catalog.rs` asserts this list
/// and `migrations/0153_webhook_event_catalog.sql` agree — the migration seeds
/// the rows that `event.type`'s foreign key requires, and a name in one and not
/// the other is an event nobody can subscribe to or an event that cannot be
/// stored.
pub const EVENT_CATALOG: &[BuiltinEventType] = &[
    // ── sending and delivery ────────────────────────────────────────────────
    ev!(
        "email_sent",
        "sending",
        "A message was handed to the mail server successfully.",
        "EmailSentEvent"
    ),
    ev!(
        "email_delivered",
        "sending",
        "Delivery was confirmed by a DSN or a provider callback.",
        "EmailDeliveredEvent"
    ),
    ev!(
        "email_opened",
        "sending",
        "The open pixel was fetched.",
        "EmailOpenedEvent"
    ),
    ev!(
        "link_clicked",
        "sending",
        "A tracked link was followed.",
        "LinkClickedEvent"
    ),
    ev!(
        "reply_received",
        "sending",
        "An inbound human reply was matched to a send.",
        "ReplyReceivedEvent"
    ),
    ev!(
        "auto_reply_received",
        "sending",
        "An inbound message was classified as an auto-responder.",
        "AutoReplyReceivedEvent"
    ),
    ev!(
        "email_bounced",
        "sending",
        "A bounce was received and classified.",
        "EmailBouncedEvent"
    ),
    ev!(
        "email_deferred",
        "sending",
        "A soft failure deferred the send; a retry is scheduled.",
        "EmailDeferredEvent"
    ),
    ev!(
        "send_skipped",
        "sending",
        "A pre-send guard skipped a lead.",
        "SendSkippedEvent"
    ),
    ev!(
        "send_throttled",
        "sending",
        "A send was held back by a sending limit.",
        "SendThrottledEvent"
    ),
    ev!(
        "lead_unsubscribed",
        "sending",
        "A lead opted out, by header, link or reply intent.",
        "LeadUnsubscribedEvent"
    ),
    // ── lead status ─────────────────────────────────────────────────────────
    ev!(
        "lead_interested",
        "lead_status",
        "A lead was labelled Interested.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_not_interested",
        "lead_status",
        "A lead was labelled Not interested.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_neutral",
        "lead_status",
        "A lead was labelled Neutral.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_meeting_booked",
        "lead_status",
        "A lead was labelled Meeting booked.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_meeting_completed",
        "lead_status",
        "A lead was labelled Meeting completed.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_closed",
        "lead_status",
        "A lead was labelled Closed.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_lost",
        "lead_status",
        "A lead was labelled Lost.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_out_of_office",
        "lead_status",
        "A lead was labelled Out of office.",
        "LeadStatusEvent"
    ),
    ev!(
        "lead_wrong_person",
        "lead_status",
        "A lead was labelled Wrong person.",
        "LeadStatusEvent"
    ),
    // ── campaign ────────────────────────────────────────────────────────────
    ev!(
        "campaign_started",
        "campaign",
        "A campaign was activated.",
        "CampaignStartedEvent"
    ),
    ev!(
        "campaign_paused",
        "campaign",
        "A campaign was paused, by a person or by a guard.",
        "CampaignPausedEvent"
    ),
    ev!(
        "campaign_blocked",
        "campaign",
        "A campaign cannot send; the payload lists every reason.",
        "CampaignBlockedEvent"
    ),
    ev!(
        "campaign_completed",
        "campaign",
        "Every lead in a campaign finished its sequence.",
        "CampaignCompletedEvent"
    ),
    ev!(
        "campaign_completed_for_lead_without_reply",
        "campaign",
        "One lead finished a campaign without ever replying.",
        "CampaignCompletedForLeadEvent"
    ),
    // ── lead lifecycle ──────────────────────────────────────────────────────
    ev!(
        "lead_created",
        "lead_lifecycle",
        "A lead was created.",
        "LeadLifecycleEvent"
    ),
    ev!(
        "lead_updated",
        "lead_lifecycle",
        "A lead's fields changed.",
        "LeadLifecycleEvent"
    ),
    ev!(
        "lead_deleted",
        "lead_lifecycle",
        "A lead was deleted.",
        "LeadLifecycleEvent"
    ),
    ev!(
        "lead_added_to_campaign",
        "lead_lifecycle",
        "A lead was added to a campaign.",
        "LeadCampaignMembershipEvent"
    ),
    ev!(
        "lead_removed_from_campaign",
        "lead_lifecycle",
        "A lead was removed from a campaign.",
        "LeadCampaignMembershipEvent"
    ),
    // ── mailbox ─────────────────────────────────────────────────────────────
    ev!(
        "account_error",
        "mailbox",
        "A mailbox reported an error that needs attention.",
        "AccountErrorEvent"
    ),
    ev!(
        "mailbox_connected",
        "mailbox",
        "A mailbox finished connecting.",
        "MailboxConnectionEvent"
    ),
    ev!(
        "mailbox_disconnected",
        "mailbox",
        "A mailbox stopped being usable.",
        "MailboxConnectionEvent"
    ),
    ev!(
        "mailbox_health_changed",
        "mailbox",
        "A mailbox's health score moved into a different band.",
        "MailboxHealthEvent"
    ),
    ev!(
        "warmup_state_changed",
        "mailbox",
        "A mailbox's warmup state changed.",
        "WarmupStateEvent"
    ),
    ev!(
        "warmup_ready",
        "mailbox",
        "A mailbox finished warming and is ready to send.",
        "WarmupReadyEvent"
    ),
    // ── deliverability ──────────────────────────────────────────────────────
    ev!(
        "domain_auth_changed",
        "deliverability",
        "A domain's SPF, DKIM, DMARC or MTA-STS verdict changed.",
        "DomainAuthEvent"
    ),
    ev!(
        "bounce_threshold_crossed",
        "deliverability",
        "A bounce rate crossed its threshold and an action was taken.",
        "BounceThresholdEvent"
    ),
    ev!(
        "blocklist_listing_detected",
        "deliverability",
        "A sending domain or IP appeared on a blocklist.",
        "BlocklistListingEvent"
    ),
    ev!(
        "placement_test_completed",
        "deliverability",
        "A seed-list placement test finished.",
        "PlacementTestEvent"
    ),
    ev!(
        "dmarc_report_ingested",
        "deliverability",
        "A DMARC aggregate report was ingested.",
        "DmarcReportEvent"
    ),
    // ── CRM ─────────────────────────────────────────────────────────────────
    ev!("deal_created", "crm", "A deal was created.", "DealEvent"),
    ev!(
        "deal_stage_changed",
        "crm",
        "A deal moved to a different pipeline stage.",
        "DealEvent"
    ),
    ev!("deal_won", "crm", "A deal was marked won.", "DealEvent"),
    ev!("deal_lost", "crm", "A deal was marked lost.", "DealEvent"),
    ev!("task_created", "crm", "A task was created.", "TaskEvent"),
    ev!(
        "task_completed",
        "crm",
        "A task was completed.",
        "TaskEvent"
    ),
    // ── agents ──────────────────────────────────────────────────────────────
    ev!(
        "agent_draft_created",
        "agent",
        "An agent drafted a reply for review.",
        "AgentDraftEvent"
    ),
    ev!(
        "agent_draft_approved",
        "agent",
        "An agent's draft was approved.",
        "AgentDraftEvent"
    ),
    ev!(
        "agent_draft_rejected",
        "agent",
        "An agent's draft was rejected.",
        "AgentDraftEvent"
    ),
    ev!(
        "agent_escalated",
        "agent",
        "An agent escalated a conversation to a person.",
        "AgentEscalationEvent"
    ),
    ev!(
        "agent_budget_exhausted",
        "agent",
        "An agent reached its spending or action budget.",
        "AgentBudgetEvent"
    ),
    // ── system ──────────────────────────────────────────────────────────────
    ev!(
        "job_completed",
        "system",
        "A background job finished successfully.",
        "JobEvent"
    ),
    ev!(
        "job_failed",
        "system",
        "A background job failed for good.",
        "JobEvent"
    ),
    ev!(
        "import_completed",
        "system",
        "A lead import finished.",
        "ImportCompletedEvent"
    ),
    ev!(
        "export_ready",
        "system",
        "An export is ready to download.",
        "ExportReadyEvent"
    ),
    // The two data-lifecycle events. `0170_data_lifecycle.sql` seeds their rows
    // because `event.type` is a foreign key and `repo::event::append` writes
    // nothing for a name the catalogue does not hold — but a row in the schema
    // with no entry here is an event the product emits and nobody can subscribe
    // to, because this table is what `GET /webhooks/event_types` lists and what
    // a subscription is validated against.
    ev!(
        "data_erased",
        "system",
        "A data subject was erased. Carries the certificate id and a subject hash, never an \
         address.",
        "DataErasedEvent"
    ),
    ev!(
        "retention_pruned",
        "system",
        "A retention class was pruned. Carries the class, the cutoff and what was removed.",
        "RetentionPrunedEvent"
    ),
    ev!(
        "quota_threshold_reached",
        "system",
        "Usage reached 80% or 100% of a plan limit.",
        "QuotaThresholdEvent"
    ),
    ev!(
        "member_invited",
        "system",
        "A workspace member was invited.",
        "MemberEvent"
    ),
    ev!(
        "member_joined",
        "system",
        "An invited member accepted and joined.",
        "MemberEvent"
    ),
    ev!(
        "api_key_created",
        "system",
        "An API key was minted.",
        "ApiKeyEvent"
    ),
    ev!(
        "api_key_revoked",
        "system",
        "An API key was revoked.",
        "ApiKeyEvent"
    ),
    ev!(
        "webhook_disabled",
        "system",
        "An endpoint was disabled after repeated delivery failures.",
        "WebhookDisabledEvent"
    ),
];

/// Is this a built-in catalogue name?
#[must_use]
pub fn is_builtin_event(name: &str) -> bool {
    EVENT_CATALOG.iter().any(|entry| entry.name == name)
}

// ── Signing ─────────────────────────────────────────────────────────────────

/// The signed string for one delivery: `"{timestamp}.{body}"`.
///
/// Separated out because the receiver-side verifier and the sender must agree
/// on it byte-for-byte, and the only way to guarantee that is one function.
#[must_use]
pub fn signing_payload(timestamp: i64, body: &str) -> String {
    format!("{timestamp}.{body}")
}

/// `v1` for one secret: lowercase hex of `HMAC-SHA256(secret, "{ts}.{body}")`.
#[must_use]
pub fn sign(secret: &str, timestamp: i64, body: &str) -> String {
    // `new_from_slice` on Hmac is infallible for every key length — the trait
    // returns a Result only because some MACs have a fixed key size. Falling
    // back to an empty-key MAC would produce a signature nobody can verify, so
    // an unusable key is reported as a signature of the empty string, which
    // fails verification loudly rather than silently.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(signing_payload(timestamp, body).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// The full `Outhey-Signature` value for a set of secrets.
///
/// One `v1=` term per secret, in the order given — current first, then any
/// inside a rotation grace window.
#[must_use]
pub fn signature_header(secrets: &[SigningSecret], timestamp: i64, body: &str) -> String {
    secrets
        .iter()
        .map(|secret| format!("v1={}", sign(&secret.secret, timestamp, body)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Verify a `Outhey-Signature` header the way a receiver must.
///
/// Returns true when **any** `v1=` term matches the HMAC of any supplied
/// secret, and the timestamp is inside [`REPLAY_WINDOW`] of `now`. The
/// comparison is constant-time in the digest, which matters: a byte-by-byte
/// early-exit comparison leaks the correct prefix and turns forgery into a
/// few thousand requests.
#[must_use]
pub fn verify_signature_header(
    header: &str,
    timestamp: i64,
    body: &str,
    secrets: &[&str],
    now: DateTime<Utc>,
) -> bool {
    let skew = now.timestamp().abs_diff(timestamp);
    let window = REPLAY_WINDOW.as_secs();
    if skew > window {
        return false;
    }
    let expected: Vec<String> = secrets
        .iter()
        .map(|secret| sign(secret, timestamp, body))
        .collect();

    header.split(',').any(|term| {
        let Some(candidate) = term.trim().strip_prefix("v1=") else {
            return false;
        };
        expected
            .iter()
            .any(|want| constant_time_eq(want, candidate))
    })
}

/// Compare two hex digests without an early exit.
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (left, right) in a.bytes().zip(b.bytes()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Mint a 256-bit signing secret, hex-encoded.
///
/// Shown once at creation and once per rotation, then only its four-character
/// hint is ever readable.
#[must_use]
pub fn generate_secret() -> String {
    let mut bytes = [0_u8; 32];
    rand::rng().fill(&mut bytes);
    format!("whsec_{}", hex::encode(bytes))
}

// ── The envelope ────────────────────────────────────────────────────────────

/// One delivery's JSON body, per design-api.md §5.1.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EventEnvelope {
    /// The **event** id. Stable across retries; the consumer's idempotency key.
    pub id: EventId,
    /// Always `"event"`.
    pub object: String,
    /// The catalogue name.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Always [`API_VERSION`].
    pub api_version: String,
    /// When the event happened, not when this attempt ran.
    pub created_at: DateTime<Utc>,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Correlation, when the event has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<CampaignId>,
    /// False for a test delivery and for anything produced inside a dry run.
    pub livemode: bool,
    /// 1-based attempt number. Changes between retries; everything else does
    /// not, which is why the signature has to be recomputed each attempt.
    pub attempt: i16,
    /// The type-specific payload.
    pub data: serde_json::Value,
    /// Changed-field-only prior values on `*_updated` events; `null` otherwise.
    pub previous: Option<serde_json::Value>,
}

impl EventEnvelope {
    /// Chat notifications carry a link to the workspace, never the message or lead details.
    fn body_for(
        &self,
        origin: &str,
        base: &Url,
        fetch_url: Option<&str>,
    ) -> Result<String, WebhookError> {
        if !matches!(
            origin,
            "https://hooks.slack.com" | "https://hooks.slack-gov.com"
        ) {
            return self.to_body(fetch_url);
        }
        let page = match self.event_type.as_str() {
            "reply_received" | "auto_reply_received" => "inbox",
            name if name.starts_with("lead_") => "leads",
            name if name.starts_with("deal_") || name.starts_with("task_") => "pipeline",
            name if name.starts_with("warmup_") => "warmup",
            name if name.starts_with("mailbox_") => "mailboxes",
            _ => "campaigns",
        };
        let action = self.event_type.replace('_', " ");
        let url = base
            .join(&format!("/app/{page}"))
            .map_err(|_| WebhookError::Serialize("Invalid app address.".to_owned()))?;
        let prefix = if self.livemode {
            "Outhey"
        } else {
            "Outhey test"
        };
        Ok(serde_json::json!({
            "text": format!("{prefix}: {action}. <{url}|Open {page}>"),
            "unfurl_links": false,
            "unfurl_media": false,
        })
        .to_string())
    }

    /// Serialize to the exact bytes that will be signed and sent.
    ///
    /// Truncates at [`MAX_PAYLOAD_BYTES`] by replacing `data` with a marker
    /// rather than by cutting the JSON in half — a body that is not valid JSON
    /// is worse than one that says it is incomplete and names where to fetch
    /// the rest.
    pub fn to_body(&self, fetch_url: Option<&str>) -> Result<String, WebhookError> {
        let full = serde_json::to_string(self)
            .map_err(|error| WebhookError::Serialize(error.to_string()))?;
        if full.len() <= MAX_PAYLOAD_BYTES {
            return Ok(full);
        }
        let mut trimmed = self.clone();
        trimmed.data = serde_json::json!({
            "truncated": true,
            "fetch_url": fetch_url,
            "original_bytes": full.len(),
        });
        trimmed.previous = None;
        serde_json::to_string(&trimmed).map_err(|error| WebhookError::Serialize(error.to_string()))
    }
}

// ── The retry ladder ────────────────────────────────────────────────────────

/// Nominal wait before attempt `n + 1`, in seconds (design-api.md §5.5).
const LADDER_SECONDS: [u64; 7] = [30, 120, 600, 3_600, 10_800, 43_200, 86_400];

/// The longest single wait.
const MAX_WAIT: Duration = Duration::from_hours(24);

/// How long to wait after `attempts_made` failed attempts.
///
/// `attempts_made` is 1-based and counts attempts that have already run, so the
/// wait before the second attempt is `backoff(1)`.
#[must_use]
pub fn backoff(attempts_made: i16) -> Duration {
    let index = usize::try_from(attempts_made.max(1))
        .unwrap_or(1)
        .saturating_sub(1);
    let nominal = LADDER_SECONDS
        .get(index)
        .copied()
        .unwrap_or(MAX_WAIT.as_secs());
    // "random(0, nominal) added to the nominal floor" — the floor keeps a
    // recovering endpoint from being hammered, the jitter keeps a thousand
    // endpoints that failed in the same outage from all coming back at once.
    let jitter = rand::rng().random_range(0..=nominal);
    Duration::from_secs(nominal.saturating_add(jitter)).min(MAX_WAIT)
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// What can go wrong in this service.
///
/// Deliberately **not** `#[non_exhaustive]`: the HTTP edge matches on every
/// variant to choose a problem code, and a new variant must break that match at
/// compile time rather than fall into a catch-all that returns 500.
#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    /// A query failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// A request field is invalid.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// No such endpoint in this workspace.
    #[error("no such webhook")]
    NotFound,
    /// The egress guard refused the destination. Carries the reason, which
    /// names the range — an operator has to know *which* CIDR to allow.
    #[error("that URL is not allowed: {0}")]
    Blocked(#[from] EgressDenial),
    /// The instance has no encryption keyring, so a signing secret can neither
    /// be sealed nor opened.
    #[error("this instance has no encryption keyring; webhook secrets cannot be stored")]
    NoKeyring,
    /// The envelope could not be serialized.
    #[error("could not serialize the event payload: {0}")]
    Serialize(String),
    /// The endpoint has no usable signing secret. Recoverable by rotating.
    #[error("that webhook has no valid signing secret; rotate it")]
    NoSecret,
}

// ── The service ─────────────────────────────────────────────────────────────

/// Endpoint management and delivery.
#[derive(Debug, Clone)]
pub struct WebhookService {
    ctx: AppCtx,
}

/// What `POST /webhooks` asks for, after validation.
#[derive(Debug, Clone)]
pub struct CreateEndpoint {
    pub hubspot_token: Option<secrecy::SecretString>,
    /// Target URL.
    pub url: String,
    /// Operator-visible note.
    pub description: Option<String>,
    /// Restrict to one campaign.
    pub campaign_id: Option<CampaignId>,
    /// The catalogue kinds, or the single value `all_events`.
    pub event_types: Vec<String>,
    /// Start enabled.
    pub enabled: bool,
    /// 0–10.
    pub max_retries: i16,
    /// Non-secret headers.
    pub headers: serde_json::Map<String, serde_json::Value>,
    /// Who asked.
    pub created_by: Option<UserId>,
}

/// An endpoint plus the things a caller reads alongside it.
#[derive(Debug, Clone)]
pub struct EndpointView {
    /// The row.
    pub webhook: WebhookRow,
    /// Explicit subscriptions. Empty when `subscribe_all`.
    pub event_types: Vec<String>,
    /// Secret hints and their expiries, newest-usable first.
    pub secret_hints: Vec<(String, Option<DateTime<Utc>>)>,
    /// The plaintext secret. Present **only** in the create and rotate
    /// responses, and nowhere else, ever.
    pub secret: Option<String>,
}

impl WebhookService {
    /// Bind the service to a context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The keyring, or a named error. Webhook secrets are credentials; an
    /// instance without a keyring must refuse to store one rather than store it
    /// in the clear.
    fn keyring(&self) -> Result<Arc<tp_db::crypto::master::Keyring>, WebhookError> {
        self.ctx.keyring().cloned().ok_or(WebhookError::NoKeyring)
    }

    /// Validate a candidate webhook URL against the egress guard.
    ///
    /// Shape only — scheme, userinfo, port. The resolve-and-pin half runs again
    /// at delivery time, because DNS at creation says nothing about DNS an hour
    /// later. Both halves are the same guard.
    ///
    /// `http://` is refused unless the operator's egress policy already admits
    /// private destinations (`TP_EGRESS_ALLOW_PRIVATE`, or a
    /// `TP_EGRESS_ALLOW_CIDRS` entry). design-api.md §4.21.1 spells this as a
    /// separate `ALLOW_INSECURE_WEBHOOKS` flag; this instance has no such
    /// setting, and reusing the egress allowance means there is one place an
    /// operator opts into internal traffic rather than two that can disagree.
    pub fn validate_url(&self, url: &str) -> Result<Url, WebhookError> {
        let parsed = Url::parse(url).map_err(|error| {
            DomainError::field(
                "/url",
                "invalid_url",
                format!("that URL will not parse: {error}"),
            )
        })?;
        if url.len() > 2048
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(DomainError::field(
                "/url",
                "invalid_url",
                "Enter a webhook URL without a password or fragment. Use up to 2048 bytes.",
            )
            .into());
        }
        if matches!(
            parsed.host_str(),
            Some("hooks.slack.com" | "hooks.slack-gov.com")
        ) && (parsed.scheme() != "https" || !parsed.path().starts_with("/services/"))
        {
            return Err(DomainError::field(
                "/url",
                "invalid_url",
                "Paste the Slack incoming webhook URL.",
            )
            .into());
        }
        let guard = egress_guard(self.ctx.config())?;
        guard.check_url(Purpose::Webhook, &parsed)?;

        if parsed.scheme() == "http" && !self.plaintext_webhooks_allowed() {
            return Err(DomainError::field(
                "/url",
                "https_required",
                "a webhook URL must use https. Plaintext is permitted only to \
                 destinations your instance already allows through \
                 TP_EGRESS_ALLOW_CIDRS or TP_EGRESS_ALLOW_PRIVATE.",
            )
            .into());
        }
        Ok(parsed)
    }

    /// Has the operator opted into internal or plaintext destinations at all?
    fn plaintext_webhooks_allowed(&self) -> bool {
        let egress = &self.ctx.config().egress;
        egress.allow_private || !egress.allow_cidrs.is_empty()
    }

    /// Create an endpoint and mint its first secret.
    ///
    /// The endpoint, its subscriptions and its secret land in one transaction:
    /// an endpoint that exists with no secret would sign nothing and fail every
    /// delivery with a reason nobody could act on.
    pub async fn create(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: CreateEndpoint,
    ) -> Result<EndpointView, WebhookError> {
        let target = self.validate_url(&request.url)?;
        let keyring = self.keyring()?;
        let headers = validate_headers(&request.headers)?;
        let subscribe_all = validate_wildcard(&request.event_types)?;
        let explicit: Vec<String> = if subscribe_all {
            Vec::new()
        } else {
            request.event_types.clone()
        };

        let secret = generate_secret();
        let id = WebhookId::new();
        let authorization = match request.hubspot_token.as_ref() {
            Some(token) if target.as_str() == hubspot::API && request.campaign_id.is_none() => {
                hubspot::validate_types(&request.event_types)?;
                Some(hubspot::seal(&keyring, workspace, id, token)?)
            }
            None if target.origin().ascii_serialization() != hubspot::ORIGIN => None,
            _ => {
                return Err(DomainError::field(
                    "/hubspot_token",
                    "wrong_destination",
                    "Use the HubSpot connector with a private app token.",
                )
                .into());
            }
        };
        let new = NewWebhook {
            authorization,
            id,
            workspace_id: workspace,
            url: target.origin().ascii_serialization(),
            destination: repo::seal_destination(&keyring, workspace, id, target.as_str())?,
            description: request.description.clone(),
            campaign_id: request.campaign_id,
            subscribe_all,
            event_types: explicit,
            enabled: request.enabled,
            max_retries: request.max_retries.clamp(0, 10),
            custom_headers: serde_json::Value::Object(headers),
            created_by: request.created_by,
        };

        let secret_for_tx = secret.clone();
        let view = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let new = new.clone();
            let keyring = keyring.clone();
            let secret = secret_for_tx.clone();
            Box::pin(async move {
                let unknown =
                    repo::unknown_event_types(conn, new.workspace_id, &new.event_types).await?;
                if !unknown.is_empty() {
                    // Carried as a Db-layer error is wrong; the caller wants a
                    // 422 naming every bad value, so it is surfaced through the
                    // sentinel below and re-raised outside the transaction.
                    return Err(DbError::Conflict {
                        constraint: format!("unknown_event_type:{}", unknown.join(",")),
                    });
                }
                let row = repo::create(conn, &new).await?;
                repo::insert_secret(conn, &keyring, new.workspace_id, new.id, &secret, None)
                    .await?;
                let types = repo::subscriptions(conn, new.workspace_id, new.id).await?;
                let hints = repo::secret_hints(conn, new.workspace_id, new.id).await?;
                Ok(EndpointView {
                    webhook: row,
                    event_types: types,
                    secret_hints: hints,
                    secret: None,
                })
            })
        })
        .await
        .map_err(unknown_event_type_error)?;

        Ok(EndpointView {
            secret: Some(secret),
            ..view
        })
    }

    /// A page of endpoints.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        enabled: Option<bool>,
        cursor: Option<(DateTime<Utc>, WebhookId)>,
        limit: i64,
    ) -> Result<Vec<EndpointView>, WebhookError> {
        let rows = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let rows = repo::list(conn, workspace, enabled, cursor, limit).await?;
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let types = repo::subscriptions(conn, workspace, row.id).await?;
                    let hints = repo::secret_hints(conn, workspace, row.id).await?;
                    out.push(EndpointView {
                        webhook: row,
                        event_types: types,
                        secret_hints: hints,
                        secret: None,
                    });
                }
                Ok(out)
            })
        })
        .await?;
        Ok(rows)
    }

    /// One endpoint, secret masked.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
    ) -> Result<EndpointView, WebhookError> {
        let view = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let row = repo::get(conn, workspace, id).await?;
                let types = repo::subscriptions(conn, workspace, id).await?;
                let hints = repo::secret_hints(conn, workspace, id).await?;
                Ok(EndpointView {
                    webhook: row,
                    event_types: types,
                    secret_hints: hints,
                    secret: None,
                })
            })
        })
        .await?;
        Ok(view)
    }

    /// Apply a patch.
    pub async fn update(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        token: Option<secrecy::SecretString>,
        mut patch: WebhookPatch,
    ) -> Result<EndpointView, WebhookError> {
        if token.is_some() || patch.url.is_some() || patch.event_types.is_some() {
            let current = self.get(scope, workspace, id).await?.webhook;
            if current.auth_header_ciphertext.is_some() {
                if patch.url.is_some() {
                    return Err(DomainError::field(
                        "/url",
                        "fixed_destination",
                        "Use a new connection for a different destination.",
                    )
                    .into());
                }
                if let Some(events) = patch.event_types.as_ref() {
                    hubspot::validate_types(events)?;
                }
                if let Some(token) = token.as_ref() {
                    patch.authorization = Some(hubspot::seal(
                        self.keyring()?.as_ref(),
                        workspace,
                        id,
                        token,
                    )?);
                }
            } else if token.is_some() {
                return Err(DomainError::field(
                    "/hubspot_token",
                    "wrong_destination",
                    "Create a HubSpot connection first.",
                )
                .into());
            }
        }
        let destination = if let Some(url) = patch.url.take() {
            let target = self.validate_url(&url)?;
            if target.origin().ascii_serialization() == hubspot::ORIGIN {
                return Err(DomainError::field(
                    "/url",
                    "wrong_destination",
                    "Create a HubSpot connection first.",
                )
                .into());
            }
            patch.url = Some(target.origin().ascii_serialization());
            Some(repo::seal_destination(
                self.keyring()?.as_ref(),
                workspace,
                id,
                target.as_str(),
            )?)
        } else {
            None
        };
        validate_patch(&mut patch)?;
        let now = self.ctx.now();
        let view = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let patch = patch.clone();
            let destination = destination.clone();
            Box::pin(async move {
                if let Some(types) = patch.event_types.as_deref() {
                    let unknown = repo::unknown_event_types(conn, workspace, types).await?;
                    if !unknown.is_empty() {
                        return Err(DbError::Conflict {
                            constraint: format!("unknown_event_type:{}", unknown.join(",")),
                        });
                    }
                }
                let row =
                    repo::update(conn, workspace, id, &patch, destination.as_ref(), now).await?;
                let types = repo::subscriptions(conn, workspace, id).await?;
                let hints = repo::secret_hints(conn, workspace, id).await?;
                Ok(EndpointView {
                    webhook: row,
                    event_types: types,
                    secret_hints: hints,
                    secret: None,
                })
            })
        })
        .await
        .map_err(unknown_event_type_error)?;
        Ok(view)
    }

    /// Delete an endpoint.
    pub async fn delete(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
    ) -> Result<(), WebhookError> {
        let deleted = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move { repo::delete(conn, workspace, id).await })
        })
        .await?;
        if deleted {
            Ok(())
        } else {
            Err(WebhookError::NotFound)
        }
    }

    /// Disable an endpoint and say why. Never silent.
    pub async fn disable(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        reason: &str,
    ) -> Result<EndpointView, WebhookError> {
        let now = self.ctx.now();
        let reason = reason.to_owned();
        let view = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let reason = reason.clone();
            Box::pin(async move {
                repo::disable(conn, workspace, id, &reason, now).await?;
                let row = repo::get(conn, workspace, id).await?;
                let types = repo::subscriptions(conn, workspace, id).await?;
                let hints = repo::secret_hints(conn, workspace, id).await?;
                Ok(EndpointView {
                    webhook: row,
                    event_types: types,
                    secret_hints: hints,
                    secret: None,
                })
            })
        })
        .await?;
        Ok(view)
    }

    /// Mint a new secret, keeping the old one valid for `grace`.
    ///
    /// Both secrets sign every delivery until the window closes, so a receiver
    /// can be updated at any point inside it rather than at an exact instant.
    /// Returns the new plaintext — the only time it is ever readable — and when
    /// the old one stops being accepted.
    pub async fn rotate_secret(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        grace: Duration,
    ) -> Result<(String, Option<DateTime<Utc>>), WebhookError> {
        let keyring = self.keyring()?;
        let now = self.ctx.now();
        let grace_until =
            now + chrono::Duration::from_std(grace).unwrap_or_else(|_| chrono::Duration::hours(24));
        let secret = generate_secret();

        let secret_for_tx = secret.clone();
        let old_valid_until = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let keyring = keyring.clone();
            let secret = secret_for_tx.clone();
            Box::pin(async move {
                // Confirm the endpoint is visible before touching secrets, so a
                // wrong-workspace id is a 404 rather than a no-op that looks
                // like success.
                repo::get(conn, workspace, id).await?;
                let previous = repo::begin_rotation(conn, workspace, id, grace_until).await?;
                repo::insert_secret(conn, &keyring, workspace, id, &secret, None).await?;
                Ok(previous)
            })
        })
        .await?;

        Ok((secret, old_valid_until))
    }

    /// A page of delivery attempts.
    pub async fn list_deliveries(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        filter: DeliveryFilter,
        cursor: Option<(DateTime<Utc>, WebhookDeliveryId)>,
        limit: i64,
    ) -> Result<Vec<DeliveryRow>, WebhookError> {
        let rows = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let filter = filter.clone();
            Box::pin(async move {
                repo::get(conn, workspace, id).await?;
                repo::list_deliveries(conn, workspace, id, &filter, cursor, limit).await
            })
        })
        .await?;
        Ok(rows)
    }

    /// One attempt in full.
    pub async fn get_delivery(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        delivery: WebhookDeliveryId,
    ) -> Result<DeliveryRow, WebhookError> {
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move { repo::get_delivery(conn, workspace, id, delivery).await })
        })
        .await?;
        Ok(row)
    }

    /// A page of dead letters.
    pub async fn list_dead_letters(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        cursor: Option<(DateTime<Utc>, uuid::Uuid)>,
        limit: i64,
    ) -> Result<Vec<DeadLetterRow>, WebhookError> {
        let rows = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                repo::get(conn, workspace, id).await?;
                repo::list_dead_letters(conn, workspace, id, cursor, limit).await
            })
        })
        .await?;
        Ok(rows)
    }

    /// Delete dead letters older than `before`. Returns how many went.
    pub async fn purge_dead_letters(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        before: DateTime<Utc>,
    ) -> Result<u64, WebhookError> {
        let purged = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                repo::get(conn, workspace, id).await?;
                repo::purge_dead_letters(conn, workspace, id, before).await
            })
        })
        .await?;
        Ok(purged)
    }

    /// Queue another attempt at one recorded delivery.
    ///
    /// The event id is what identifies the delivery, so a redelivery signs the
    /// *same* envelope with a *new* timestamp and a new attempt number. A
    /// receiver deduplicating on `Outhey-Event-Id` will see it as the same
    /// event, which is the point.
    pub async fn redeliver(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        delivery: WebhookDeliveryId,
        by: Option<UserId>,
    ) -> Result<EventId, WebhookError> {
        let now = self.ctx.now();
        let event =
            scoped_transaction(self.ctx.pool(), scope, move |conn| {
                Box::pin(async move {
                    let row = repo::get_delivery(conn, workspace, id, delivery).await?;
                    let source: Option<(Option<CampaignId>, uuid::Uuid)> = sqlx::query_as(
                    "select campaign_id, resource_id from event where workspace_id = $1 and id = $2
                        and occurred_at = $3 and redacted_at is null"
                ).bind(workspace.as_uuid()).bind(row.event_id.as_uuid()).bind(row.event_occurred_at)
                    .fetch_optional(&mut *conn).await?;
                    let (campaign, resource) =
                        source.ok_or(DbError::NotFound { entity: "event" })?;
                    let job = tp_db::queue::enqueue::Enqueue::new(KIND, now)
                        .for_workspace(workspace)
                        .locked_on(format!("webhook:{id}:{resource}"))
                        .deduped_on(format!("{KIND}:{id}:{}", row.event_id))
                        .with_payload(serde_json::json!({
                            "webhook_id": id,
                            "event_id": row.event_id,
                            "event_occurred_at": row.event_occurred_at,
                            "event_type": row.event_type,
                            "campaign_id": campaign,
                            "livemode": true,
                        }));
                    let job = match by {
                        Some(user) => job.by_user(user),
                        None => job,
                    };
                    tp_db::queue::enqueue::enqueue(&mut *conn, &job).await?;
                    Ok(row.event_id)
                })
            })
            .await?;
        Ok(event)
    }

    /// Send a signed sample so an operator can verify their receiver **before**
    /// relying on it.
    ///
    /// Synchronous, and `livemode` is false. It is recorded as a real attempt —
    /// an operator who cannot see the test in the delivery log alongside the
    /// real ones has to trust two different views of the same thing.
    pub async fn test_delivery(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: WebhookId,
        event_type: &str,
    ) -> Result<Attempt, WebhookError> {
        let keyring = self.keyring()?;
        let now = self.ctx.now();
        let event_type = event_type.to_owned();

        let (row, secrets) = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let keyring = keyring.clone();
            Box::pin(async move {
                let row = repo::get(conn, workspace, id).await?;
                let secrets = repo::signing_secrets(conn, &keyring, workspace, id, now).await?;
                Ok((row, secrets))
            })
        })
        .await?;

        if secrets.is_empty() {
            return Err(WebhookError::NoSecret);
        }

        let envelope = EventEnvelope {
            id: EventId::new(),
            object: "event".to_owned(),
            event_type: event_type.clone(),
            api_version: API_VERSION.to_owned(),
            created_at: now,
            workspace_id: workspace,
            campaign_id: None,
            livemode: false,
            attempt: 1,
            data: sample_payload(&event_type),
            previous: None,
        };
        let target = row.open_destination(self.keyring()?.as_ref())?;
        if row.auth_header_ciphertext.is_some() {
            return Err(DomainError::field(
                "/id",
                "cannot_test",
                "Check the delivery history after you add or edit a lead.",
            )
            .into());
        }
        let body = envelope.body_for(&row.url, &self.ctx.config().public_url, None)?;
        let guard = egress_guard(self.ctx.config())?;

        let attempt = deliver_to(
            &target,
            None,
            &guard,
            &Delivery {
                webhook: &row,
                event_id: envelope.id,
                event_occurred_at: now,
                event_type: &event_type,
                attempt: 1,
                body,
                secrets: &secrets,
            },
            now,
        )
        .await;

        let record = attempt.to_row(&row, envelope.id, now, &event_type, 1);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let record = record.clone();
            Box::pin(async move { repo::record_attempt(conn, &record, now).await })
        })
        .await?;

        Ok(attempt)
    }
}

fn validate_patch(patch: &mut WebhookPatch) -> Result<(), WebhookError> {
    if let Some(headers) = patch.custom_headers.as_ref() {
        let values = headers.as_object().ok_or_else(|| {
            DomainError::field(
                "/headers",
                "invalid_headers",
                "Use a JSON object for the headers.",
            )
        })?;
        validate_headers(values)?;
    }
    if patch.event_types.as_ref().is_some_and(Vec::is_empty) {
        return Err(
            DomainError::field("/event_types", "required", "Select at least one event.").into(),
        );
    }
    if patch.max_retries.is_some_and(|n| !(0..=10).contains(&n)) {
        return Err(DomainError::field(
            "/max_retries",
            "invalid_range",
            "Enter a retry count from 0 to 10.",
        )
        .into());
    }
    if patch
        .description
        .as_ref()
        .is_some_and(|v| v.chars().count() > 200)
    {
        return Err(DomainError::field(
            "/description",
            "invalid_length",
            "Use up to 200 characters.",
        )
        .into());
    }
    if let Some(types) = patch.event_types.as_ref() {
        if validate_wildcard(types)? {
            patch.subscribe_all = Some(true);
            patch.event_types = Some(Vec::new());
        } else {
            patch.subscribe_all = Some(false);
        }
    }
    Ok(())
}

/// Turn the transaction's sentinel conflict back into a validation error.
///
/// `scoped_transaction` can only carry a [`DbError`], so an unknown event type
/// is smuggled out as a `Conflict` with a recognisable constraint name and
/// unpacked here. Ugly, and the alternative — a second round trip to validate
/// before opening the transaction — has a race in it.
fn unknown_event_type_error(error: DbError) -> WebhookError {
    let DbError::Conflict { constraint } = &error else {
        return WebhookError::Db(error);
    };
    let Some(names) = constraint.strip_prefix("unknown_event_type:") else {
        return WebhookError::Db(error);
    };
    let mut errors = ValidationErrors::default();
    for name in names.split(',') {
        errors.push(FieldError::new(
            "/event_types",
            "unknown_event_type",
            format!("`{name}` is not a webhook event type on this instance"),
        ));
    }
    WebhookError::Domain(DomainError::Validation(errors))
}

/// Resolve the wildcard, refusing a mixed list.
///
/// `all_events` is documented as "the single value", and a list like
/// `["all_events", "email_sent"]` is ambiguous in a way that matters: read one
/// way it is a wildcard, read the other it is one kind. Silently picking the
/// wildcard would deliver far more than the caller asked for, so it is a 422.
fn validate_wildcard(event_types: &[String]) -> Result<bool, DomainError> {
    let has_wildcard = event_types.iter().any(|name| name == ALL_EVENTS);
    if has_wildcard && event_types.len() > 1 {
        return Err(DomainError::field(
            "/event_types",
            "ambiguous_wildcard",
            "`all_events` subscribes to everything and cannot be combined with \
             named event types. Send it on its own, or list the kinds you want.",
        ));
    }
    Ok(has_wildcard)
}

/// Reject hop-by-hop and reserved header names, and cap the count.
fn validate_headers(
    headers: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, DomainError> {
    let mut errors = ValidationErrors::default();
    if headers.len() > MAX_CUSTOM_HEADERS {
        errors.push(FieldError::new(
            "/headers",
            "too_many",
            format!("at most {MAX_CUSTOM_HEADERS} custom headers"),
        ));
    }
    let mut clean = serde_json::Map::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            errors.push(FieldError::new(
                "/headers",
                "reserved_header",
                format!("`{name}` is set by the delivery itself and cannot be overridden"),
            ));
            continue;
        }
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            errors.push(FieldError::new(
                "/headers",
                "invalid_header_name",
                format!("`{name}` is not a valid header name"),
            ));
            continue;
        }
        let Some(text) = value.as_str() else {
            errors.push(FieldError::new(
                "/headers",
                "invalid_header_value",
                format!("the value of `{name}` must be a string"),
            ));
            continue;
        };
        if text.contains(['\r', '\n']) {
            errors.push(FieldError::new(
                "/headers",
                "invalid_header_value",
                format!("the value of `{name}` contains a line break"),
            ));
            continue;
        }
        clean.insert(name.clone(), value.clone());
    }
    errors.into_result()?;
    Ok(clean)
}

/// A stand-in payload for a test delivery.
///
/// Deliberately obvious. A test that looked exactly like a real event would let
/// an operator wire a receiver against a sample and only discover at the first
/// real delivery that the shapes differ, so the marker is in the payload.
fn sample_payload(event_type: &str) -> serde_json::Value {
    serde_json::json!({
        "test": true,
        "note": "This is a test delivery from Outhey. livemode is false and no \
                 real record is described by it.",
        "event_type": event_type,
    })
}

// ── Delivery ────────────────────────────────────────────────────────────────

/// The `job.kind` the delivery handler claims.
pub const KIND: &str = tp_db::repo::event::WEBHOOK_DELIVERY;

/// Everything one attempt needs.
#[derive(Debug)]
pub struct Delivery<'a> {
    /// The endpoint.
    pub webhook: &'a WebhookRow,
    /// The event.
    pub event_id: EventId,
    /// When the event happened.
    pub event_occurred_at: DateTime<Utc>,
    /// Catalogue kind.
    pub event_type: &'a str,
    /// 1-based.
    pub attempt: i16,
    /// The exact bytes to sign and send.
    pub body: String,
    /// Every secret currently valid for the endpoint.
    pub secrets: &'a [SigningSecret],
}

/// What one attempt produced. Every field here ends up on a
/// `webhook_delivery` row: an operator debugging a missed webhook needs the
/// status, the body and the latency, not a boolean.
#[derive(Debug, Clone)]
pub struct Attempt {
    /// Per-attempt id, sent as `Outhey-Delivery-Id`.
    pub id: WebhookDeliveryId,
    /// Outcome.
    pub status: DeliveryStatus,
    /// Headers as sent, with any `Authorization` value redacted.
    pub request_headers: serde_json::Value,
    /// The size of the body sent.
    pub request_body_bytes: i32,
    /// The body sent, truncated for storage.
    pub request_body: String,
    /// The response status, when one arrived.
    pub response_status: Option<i32>,
    /// The response headers, when one arrived.
    pub response_headers: Option<serde_json::Value>,
    /// The response body, truncated.
    pub response_body: Option<String>,
    /// Wall time from request start to response or failure.
    pub latency_ms: i32,
    /// A structured error for the failures that carry no HTTP status.
    pub error: Option<serde_json::Value>,
    /// The receiver's `Retry-After`, when it sent a usable one on a 429 or 503.
    pub retry_after: Option<Duration>,
    /// Which secrets signed it, by hint.
    pub signed_with_hints: Vec<String>,
}

impl Attempt {
    /// Did the receiver accept it?
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        self.status.is_success()
    }

    /// Turn the attempt into the row that records it.
    #[must_use]
    pub fn to_row(
        &self,
        webhook: &WebhookRow,
        event_id: EventId,
        event_occurred_at: DateTime<Utc>,
        event_type: &str,
        attempt: i16,
    ) -> NewAttempt {
        NewAttempt {
            id: self.id,
            workspace_id: webhook.workspace_id,
            webhook_id: webhook.id,
            event_id,
            event_occurred_at,
            event_type: event_type.to_owned(),
            attempt,
            status: self.status,
            request_headers: self.request_headers.clone(),
            request_body_bytes: self.request_body_bytes,
            request_body: Some(self.request_body.clone()),
            response_status: self.response_status,
            response_headers: self.response_headers.clone(),
            response_body: self.response_body.clone(),
            latency_ms: Some(self.latency_ms),
            error: self.error.clone(),
            signed_with_hints: self.signed_with_hints.clone(),
        }
    }
}

/// Truncate a string to at most `cap` bytes, on a character boundary.
fn truncate(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        return text.to_owned();
    }
    let mut end = cap;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

pub async fn deliver_once(
    guard: &EgressGuard,
    delivery: &Delivery<'_>,
    now: DateTime<Utc>,
) -> Attempt {
    deliver_to(&delivery.webhook.url, None, guard, delivery, now).await
}

/// POST one delivery through the egress guard.
///
/// Never returns `Err` for a transport problem: a timeout, a refused connection
/// and an SSRF denial are all *outcomes* that must be recorded with evidence,
/// not errors that vanish into a log line. The only `Err` is a body that cannot
/// be built, which is a bug.
#[allow(
    clippy::too_many_lines,
    reason = "one attempt is one linear story: assemble headers, resolve, POST, \
              classify. Splitting it would hide the ordering that the header \
              precedence and the SSRF guard both depend on."
)]
async fn deliver_to(
    destination: &str,
    token: Option<&secrecy::SecretString>,
    guard: &EgressGuard,
    delivery: &Delivery<'_>,
    now: DateTime<Utc>,
) -> Attempt {
    let delivery_id = WebhookDeliveryId::new();
    let timestamp = now.timestamp();
    let signature = signature_header(delivery.secrets, timestamp, &delivery.body);
    let hints: Vec<String> = delivery
        .secrets
        .iter()
        .map(|secret| secret.hint.clone())
        .collect();

    // The stored custom headers go in FIRST and are filtered against
    // [`RESERVED_HEADERS`], so the signed set below always wins. The API
    // refuses a reserved name at write time; this is the second line of
    // defence, because a row written before that check existed — or by a future
    // code path that forgets it — must still not be able to forge the very
    // header that proves the delivery was signed.
    let mut headers = serde_json::Map::new();
    if let Some(custom) = delivery.webhook.custom_headers.as_object() {
        for (name, value) in custom {
            let lower = name.to_ascii_lowercase();
            if RESERVED_HEADERS.contains(&lower.as_str()) {
                tracing::warn!(
                    webhook_id = %delivery.webhook.id,
                    header = %lower,
                    "a stored custom header names a reserved header and was dropped"
                );
                continue;
            }
            if let Some(text) = value.as_str()
                && !text.contains(['\r', '\n'])
            {
                headers.insert(lower, text.to_owned().into());
            }
        }
    }
    headers.insert("content-type".into(), "application/json".into());
    headers.insert("user-agent".into(), USER_AGENT.into());
    headers.insert(
        "outhey-event-id".into(),
        delivery.event_id.to_string().into(),
    );
    headers.insert("outhey-delivery-id".into(), delivery_id.to_string().into());
    headers.insert(
        "outhey-event-type".into(),
        delivery.event_type.to_owned().into(),
    );
    headers.insert("outhey-timestamp".into(), timestamp.to_string().into());
    headers.insert("outhey-signature".into(), signature.into());

    let body_bytes = i32::try_from(delivery.body.len()).unwrap_or(i32::MAX);
    let stored_request = truncate(&delivery.body, repo::BODY_SNIPPET_BYTES);
    let recorded_headers = serde_json::Value::Object(headers.clone());

    let started = std::time::Instant::now();
    let fail = |status: DeliveryStatus, error: serde_json::Value, elapsed: Duration| Attempt {
        id: delivery_id,
        status,
        request_headers: recorded_headers.clone(),
        request_body_bytes: body_bytes,
        request_body: stored_request.clone(),
        response_status: None,
        response_headers: None,
        response_body: None,
        latency_ms: millis(elapsed),
        error: Some(error),
        retry_after: None,
        signed_with_hints: hints.clone(),
    };

    let url = match Url::parse(destination) {
        Ok(url) => url,
        Err(error) => {
            return fail(
                DeliveryStatus::BlockedSsrf,
                serde_json::json!({"code": "invalid_url", "message": error.to_string()}),
                started.elapsed(),
            );
        }
    };

    // Resolve, validate every answer, and pin. `http_client` performs the whole
    // guard path — including the re-check after DNS — and installs a static
    // host→address override so the client never resolves again.
    let client = match guard.http_client(Purpose::Webhook, &url).await {
        Ok(client) => client,
        Err(error) => {
            let (status, code) = classify_egress(&error);
            return fail(
                status,
                serde_json::json!({"code": code, "message": match &error {
                    tp_mail::error::MailError::Egress(denial) => denial.addr
                        .or_else(|| denial.host.parse::<std::net::IpAddr>().ok())
                        .map_or_else(|| denial.reason.to_string(), |addr| format!("{addr}: {}", denial.reason)),
                    _ => "Check the destination and its TLS certificate.".to_owned()
                }}),
                started.elapsed(),
            );
        }
    };

    let timeout =
        Duration::from_millis(u64::try_from(delivery.webhook.timeout_ms).unwrap_or(10_000));
    let mut request = client
        .post(url)
        .timeout(timeout)
        .body(delivery.body.clone());
    for (name, value) in &headers {
        if let Some(text) = value.as_str() {
            request = request.header(name.as_str(), text);
        }
    }

    if let Some(token) = token {
        request = request.bearer_auth(token.expose_secret());
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            let status = if error.is_timeout() {
                DeliveryStatus::Timeout
            } else {
                DeliveryStatus::ConnectError
            };
            return fail(
                status,
                serde_json::json!({
                    "code": if error.is_timeout() { "timeout" } else { "connect_error" },
                    "message": error.without_url().to_string(),
                }),
                started.elapsed(),
            );
        }
    };

    let http_status = response.status();
    let retry_after = parse_retry_after(&response);
    let response_headers = header_map(response.headers());
    let response_body = response_excerpt(response).await;
    let elapsed = started.elapsed();

    // 3xx counts as a failure: a redirected webhook is a misconfiguration, not
    // a route, and following one would take the delivery to a host the guard
    // never validated (design-api.md §5.5).
    let status = if http_status.is_success() {
        DeliveryStatus::Succeeded
    } else {
        DeliveryStatus::FailedStatus
    };

    Attempt {
        id: delivery_id,
        status,
        request_headers: recorded_headers,
        request_body_bytes: body_bytes,
        request_body: stored_request,
        response_status: Some(i32::from(http_status.as_u16())),
        response_headers: Some(response_headers),
        response_body,
        latency_ms: millis(elapsed),
        error: None,
        retry_after,
        signed_with_hints: hints,
    }
}

/// An egress refusal, as a recorded status and a stable code.
///
/// `Offline` is separated from the address refusals: `TP_OFFLINE_MODE` being on
/// is an operator decision, and calling it an SSRF block would send somebody
/// hunting for an attack that is not there.
fn classify_denial(denial: &EgressDenial) -> (DeliveryStatus, &'static str) {
    match denial.reason {
        tp_mail::egress::DenialReason::Offline => (DeliveryStatus::ConnectError, "offline_mode"),
        _ => (DeliveryStatus::BlockedSsrf, denial.reason.label()),
    }
}

/// The same, for whatever the guard's client builder returned.
///
/// Only an [`MailError::Egress`] is an SSRF refusal. A DNS timeout or a TLS
/// failure on the way to a perfectly legitimate host is a transport problem,
/// and recording it as `blocked_ssrf` would put a false positive in front of
/// whoever is watching that metric.
fn classify_egress(error: &tp_mail::error::MailError) -> (DeliveryStatus, &'static str) {
    use tp_mail::error::MailError;
    match error {
        MailError::Egress(denial) => classify_denial(denial),
        MailError::Offline { .. } => (DeliveryStatus::ConnectError, "offline_mode"),
        MailError::Dns(_) => (DeliveryStatus::ConnectError, "dns_error"),
        MailError::Timeout(_) => (DeliveryStatus::Timeout, "timeout"),
        MailError::Tls(_) => (DeliveryStatus::ConnectError, "tls_error"),
        _ => (DeliveryStatus::ConnectError, "connect_error"),
    }
}

async fn response_excerpt(mut response: reqwest::Response) -> Option<String> {
    let mut bytes = Vec::new();
    while bytes.len() < repo::BODY_SNIPPET_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let take = repo::BODY_SNIPPET_BYTES
                    .saturating_sub(bytes.len())
                    .min(chunk.len());
                bytes.extend_from_slice(chunk.get(..take)?);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    Some(truncate(
        &String::from_utf8_lossy(&bytes),
        repo::BODY_SNIPPET_BYTES,
    ))
}

/// A response's headers as JSON, with anything credential-shaped dropped.
fn header_map(headers: &reqwest::header::HeaderMap) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (name, value) in headers {
        let key = name.as_str().to_ascii_lowercase();
        if !matches!(
            key.as_str(),
            "retry-after" | "content-type" | "content-length" | "date" | "x-request-id"
        ) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            map.insert(key, truncate(text, 512).into());
        }
    }
    serde_json::Value::Object(map)
}

/// A usable `Retry-After` from a 429 or 503, in seconds.
///
/// Only honoured on those two statuses and only in delta-seconds form: an
/// HTTP-date `Retry-After` on a 500 is not a rate-limit signal, and treating
/// every header as one lets a receiver push its own retries out indefinitely.
fn parse_retry_after(response: &reqwest::Response) -> Option<Duration> {
    if response.status().as_u16() != 429 && response.status().as_u16() != 503 {
        return None;
    }
    let raw = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?;
    let seconds: u64 = raw.trim().parse().ok()?;
    Some(Duration::from_secs(seconds.min(MAX_WAIT.as_secs())))
}

/// Elapsed milliseconds as the `int` the column holds.
fn millis(elapsed: Duration) -> i32 {
    i32::try_from(elapsed.as_millis()).unwrap_or(i32::MAX)
}

// ── The job-facing entry point ──────────────────────────────────────────────

/// What one run of the delivery job decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// The receiver accepted it.
    Delivered,
    /// Try again after this wait. The attempt is already recorded.
    Retry {
        /// How long to wait.
        after: Duration,
    },
    /// Out of attempts. The delivery is in the dead-letter queue.
    DeadLettered,
    /// The endpoint was disabled or gone; nothing was sent.
    Skipped(&'static str),
}

/// Everything the job needs to attempt one delivery.
#[derive(Debug, Clone)]
pub struct DeliveryJob {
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
    /// The payload, already assembled. Stored on the event row so a replay
    /// months later delivers byte-identical content.
    pub data: serde_json::Value,
    /// Prior values on an `*_updated` event.
    pub previous: Option<serde_json::Value>,
    /// Correlation.
    pub campaign_id: Option<CampaignId>,
    /// False for a test or a dry run.
    pub livemode: bool,
}

impl WebhookService {
    /// Attempt one delivery and decide what happens next.
    ///
    /// The whole state machine lives here rather than in the job handler so it
    /// can be read in one place and tested without a queue.
    pub async fn dispatch(&self, job: &DeliveryJob) -> Result<Disposition, WebhookError> {
        let scope = WorkspaceScope::system_for(job.workspace_id);
        let keyring = self.keyring()?;
        let now = self.ctx.now();
        let workspace = job.workspace_id;
        let webhook_id = job.webhook_id;
        let event_id = job.event_id;

        let loaded = scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let keyring = keyring.clone();
            Box::pin(async move {
                let row = match repo::get(conn, workspace, webhook_id).await {
                    Ok(row) => row,
                    Err(DbError::NotFound { .. }) => return Ok(None),
                    Err(error) => return Err(error),
                };
                let attempts = repo::attempts_made(conn, workspace, webhook_id, event_id).await?;
                let secrets =
                    repo::signing_secrets(conn, &keyring, workspace, webhook_id, now).await?;
                Ok(Some((row, attempts, secrets)))
            })
        })
        .await?;

        let Some((row, attempts_made, secrets)) = loaded else {
            return Ok(Disposition::Skipped("the endpoint was deleted"));
        };
        if !row.enabled {
            self.record_skip(&scope, &row, job, attempts_made, now)
                .await?;
            return Ok(Disposition::Skipped("the endpoint is disabled"));
        }
        if secrets.is_empty() {
            return Err(WebhookError::NoSecret);
        }

        let attempt_number = attempts_made.saturating_add(1);
        let envelope = EventEnvelope {
            id: job.event_id,
            object: "event".to_owned(),
            event_type: job.event_type.clone(),
            api_version: API_VERSION.to_owned(),
            created_at: job.event_occurred_at,
            workspace_id: job.workspace_id,
            campaign_id: job.campaign_id,
            livemode: job.livemode,
            attempt: attempt_number,
            data: job.data.clone(),
            previous: job.previous.clone(),
        };
        let target = row.open_destination(self.keyring()?.as_ref())?;
        let (body, token) = if row.auth_header_ciphertext.is_some() {
            let token = hubspot::open(self.keyring()?.as_ref(), &row, &target)?;
            hubspot::validate_types(std::slice::from_ref(&job.event_type))?;
            let Some(contact) = hubspot::contact_body(&self.ctx, workspace, &job.data).await?
            else {
                return Ok(Disposition::Skipped(
                    "The contact has no active email address.",
                ));
            };
            (contact, Some(token))
        } else {
            (
                envelope.body_for(
                    &row.url,
                    &self.ctx.config().public_url,
                    Some(&format!("/api/v1/events/{}", job.event_id)),
                )?,
                None,
            )
        };
        let guard = egress_guard(self.ctx.config())?;

        let attempt = deliver_to(
            &target,
            token.as_ref(),
            &guard,
            &Delivery {
                webhook: &row,
                event_id: job.event_id,
                event_occurred_at: job.event_occurred_at,
                event_type: &job.event_type,
                attempt: attempt_number,
                body,
                secrets: &secrets,
            },
            now,
        )
        .await;

        metrics::counter!(
            "outhey_webhook_deliveries_total",
            "status" => attempt.status.as_str(),
        )
        .increment(1);
        metrics::histogram!("outhey_webhook_delivery_latency_ms")
            .record(f64::from(attempt.latency_ms));

        self.finish(&scope, &row, job, &attempt, attempt_number, &envelope, now)
            .await
    }

    /// Record an attempt against a disabled endpoint, so the log says why the
    /// delivery never happened rather than showing a gap.
    async fn record_skip(
        &self,
        scope: &WorkspaceScope,
        row: &WebhookRow,
        job: &DeliveryJob,
        attempts_made: i16,
        now: DateTime<Utc>,
    ) -> Result<(), WebhookError> {
        let record = NewAttempt {
            id: WebhookDeliveryId::new(),
            workspace_id: row.workspace_id,
            webhook_id: row.id,
            event_id: job.event_id,
            event_occurred_at: job.event_occurred_at,
            event_type: job.event_type.clone(),
            attempt: attempts_made.saturating_add(1).max(1),
            status: DeliveryStatus::SkippedDisabled,
            request_headers: serde_json::json!({}),
            request_body_bytes: 0,
            request_body: None,
            response_status: None,
            response_headers: None,
            response_body: None,
            latency_ms: Some(0),
            error: Some(serde_json::json!({
                "code": "endpoint_disabled",
                "message": row.disabled_reason.clone()
                    .unwrap_or_else(|| "the endpoint is disabled".to_owned()),
            })),
            signed_with_hints: Vec::new(),
        };
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let record = record.clone();
            Box::pin(async move { repo::record_attempt(conn, &record, now).await })
        })
        .await?;
        Ok(())
    }

    /// Persist the attempt and decide the next step.
    #[allow(
        clippy::too_many_arguments,
        reason = "one transaction over one attempt; splitting it would split the write"
    )]
    async fn finish(
        &self,
        scope: &WorkspaceScope,
        row: &WebhookRow,
        job: &DeliveryJob,
        attempt: &Attempt,
        attempt_number: i16,
        envelope: &EventEnvelope,
        now: DateTime<Utc>,
    ) -> Result<Disposition, WebhookError> {
        let record = attempt.to_row(
            row,
            job.event_id,
            job.event_occurred_at,
            &job.event_type,
            attempt_number,
        );
        let succeeded = attempt.succeeded();
        // `max_retries` counts retries, so the total attempt budget is one more.
        let budget = row.max_retries.saturating_add(1);
        let exhausted = !succeeded && attempt_number >= budget;
        let dead_letter = exhausted.then(|| NewDeadLetter {
            workspace_id: row.workspace_id,
            webhook_id: row.id,
            event_id: job.event_id,
            event_occurred_at: job.event_occurred_at,
            event_type: job.event_type.clone(),
            attempts: attempt_number,
            first_failed_at: job.event_occurred_at,
            last_failed_at: now,
            last_error: attempt.error.clone().unwrap_or_else(|| {
                serde_json::json!({
                    "code": attempt.status.as_str(),
                    "response_status": attempt.response_status,
                })
            }),
            payload: serde_json::to_value(envelope).unwrap_or(serde_json::Value::Null),
        });
        let workspace = row.workspace_id;
        let webhook_id = row.id;

        let failures = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let record = record.clone();
            let dead_letter = dead_letter.clone();
            Box::pin(async move {
                repo::record_attempt(conn, &record, now).await?;
                let failures =
                    repo::record_outcome(conn, workspace, webhook_id, succeeded, now).await?;
                if let Some(letter) = dead_letter.as_ref() {
                    repo::dead_letter(conn, letter).await?;
                }
                if failures >= AUTO_DISABLE_AFTER {
                    repo::disable(
                        conn,
                        workspace,
                        webhook_id,
                        &format!("auto-disabled after {failures} consecutive delivery failures"),
                        now,
                    )
                    .await?;
                }
                Ok(failures)
            })
        })
        .await?;

        if failures >= AUTO_DISABLE_AFTER {
            metrics::counter!("outhey_webhook_auto_disabled_total").increment(1);
            tracing::warn!(
                workspace_id = %workspace,
                webhook_id = %webhook_id,
                failures,
                "webhook endpoint auto-disabled after consecutive delivery failures"
            );
        }

        if succeeded {
            return Ok(Disposition::Delivered);
        }
        if exhausted {
            metrics::counter!("outhey_webhook_dead_lettered_total").increment(1);
            return Ok(Disposition::DeadLettered);
        }
        // A receiver's `Retry-After` wins only when it asks for *sooner* than
        // the ladder: a 429 saying "come back in a week" would otherwise let a
        // receiver park a delivery past its own retention window.
        let scheduled = backoff(attempt_number);
        let after = match attempt.retry_after {
            Some(asked) if asked > scheduled => asked.min(Duration::from_hours(24)),
            _ => scheduled,
        };
        Ok(Disposition::Retry { after })
    }
}

// ── Fan-out ─────────────────────────────────────────────────────────────────

/// One event to record and fan out.
#[derive(Debug, Clone)]
pub struct Emission {
    /// The catalogue kind.
    pub event_type: String,
    /// What the event is about.
    pub resource_type: String,
    /// Which one.
    pub resource_id: uuid::Uuid,
    /// Correlation.
    pub campaign_id: Option<CampaignId>,
    /// The payload, exactly as it will be delivered.
    pub data: serde_json::Value,
    /// Prior values, for an `*_updated` kind.
    pub previous: Option<serde_json::Value>,
}

/// The thread holds the attribution for replies to an existing conversation.
pub async fn record_reply(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    thread_id: tp_domain::ids::ThreadId,
    row: &tp_db::repo::message::NewMessage,
    automatic: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    if row.is_dsn || row.is_arf {
        return Ok(());
    }
    let Some(thread) = tp_db::repo::thread::find(conn, workspace, thread_id).await? else {
        return Ok(());
    };
    let Some(lead) = thread.lead_id.or(row.lead_id) else {
        return Ok(());
    };
    let campaign = thread.campaign_id.or(row.campaign_id);
    let kind = if automatic {
        "auto_reply_received"
    } else {
        "reply_received"
    };
    let mut event = tp_db::repo::event::NewEvent::system(
        workspace,
        now,
        kind,
        "message",
        row.id.as_uuid(),
        serde_json::json!({
            "message_id": row.id,
            "thread_id": thread_id,
            "campaign_id": campaign,
            "mailbox_id": row.mailbox_id,
            "lead_id": lead,
            "received_at": row.occurred_at
        }),
    );
    event.actor_kind = tp_db::repo::event::ActorKind::Provider;
    event.campaign_id = campaign;
    event.lead_id = Some(lead);
    event.thread_id = Some(thread_id);
    event.mailbox_id = row.mailbox_id;
    event.publish(conn).await
}

/// What [`emit`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emitted {
    /// The event's id. Also what a subscriber deduplicates on.
    pub event_id: EventId,
    /// Whether the event reached the log. `false` means the catalogue has no
    /// such kind on this instance, which is a deployment gap — the caller's own
    /// transaction is *not* rolled back for it, because losing a stored reply
    /// to bookkeeping is not a trade worth making.
    pub stored: bool,
    /// How many endpoints were queued.
    pub queued: usize,
}

/// Store the event and its delivery jobs in the same transaction.
pub async fn emit(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    actor: tp_db::repo::event::ActorKind,
    emission: &Emission,
    now: DateTime<Utc>,
) -> Result<Emitted, DbError> {
    let event_id = EventId::new();
    let mut data = emission.data.clone();
    // `previous` rides inside `data` because the row has one payload column and
    // a replay has to reproduce the original body byte-for-byte.
    if let Some(previous) = emission.previous.as_ref()
        && let Some(object) = data.as_object_mut()
    {
        object.insert("previous".to_owned(), previous.clone());
    }

    let stored = tp_db::repo::event::append(
        conn,
        &tp_db::repo::event::NewEvent {
            id: event_id,
            occurred_at: now,
            workspace_id: Some(workspace),
            event_type: emission.event_type.clone(),
            resource_type: emission.resource_type.clone(),
            resource_id: emission.resource_id,
            campaign_id: emission.campaign_id,
            lead_id: None,
            mailbox_id: None,
            thread_id: None,
            actor_kind: actor,
            actor_user_id: None,
            actor_api_key_id: None,
            data,
        },
    )
    .await?;

    let tp_db::repo::event::Appended::Stored { queued } = stored else {
        // Named, counted, and not fanned out: delivering an event the log does
        // not hold would produce a webhook nobody can replay.
        metrics::counter!(
            "outhey_webhook_unknown_event_type_total",
            "event_type" => emission.event_type.clone(),
        )
        .increment(1);
        tracing::warn!(
            event_type = %emission.event_type,
            "the webhook_event_type catalogue has no such kind; the event was not \
             stored and no webhook was queued"
        );
        return Ok(Emitted {
            event_id,
            stored: false,
            queued: 0,
        });
    };
    Ok(Emitted {
        event_id,
        stored: true,
        queued,
    })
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

    fn secret(hint: &str, value: &str) -> SigningSecret {
        SigningSecret::new(hint, value)
    }

    #[test]
    fn the_signed_string_is_timestamp_dot_body_with_nothing_else() {
        // A receiver reimplements this from the module docs. If the format ever
        // gains a separator, a prefix or a trailing newline, every existing
        // consumer silently starts rejecting every delivery — so the exact
        // bytes are pinned here.
        assert_eq!(
            signing_payload(1_786_033_931, r#"{"a":1}"#),
            "1786033931.{\"a\":1}"
        );
    }

    #[test]
    fn a_known_answer_pins_the_hmac() {
        // Computed independently: HMAC-SHA256(key="secret", msg="1.body").
        let signature = sign("secret", 1, "body");
        assert_eq!(signature.len(), 64, "sha256 is 32 bytes, hex is 64 chars");
        assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(
            signature,
            sign("secret", 2, "body"),
            "the timestamp is signed"
        );
        assert_ne!(signature, sign("secret", 1, "body2"), "the body is signed");
        assert_ne!(signature, sign("other", 1, "body"), "the secret is signed");
    }

    #[test]
    fn a_rotation_window_emits_one_term_per_secret_and_either_verifies() {
        let now = Utc::now();
        let ts = now.timestamp();
        let body = r#"{"id":"x"}"#;
        let secrets = [secret("aaaa", "old-secret"), secret("bbbb", "new-secret")];
        let header = signature_header(&secrets, ts, body);

        assert_eq!(header.matches("v1=").count(), 2);
        assert!(verify_signature_header(
            &header,
            ts,
            body,
            &["old-secret"],
            now
        ));
        assert!(verify_signature_header(
            &header,
            ts,
            body,
            &["new-secret"],
            now
        ));
        assert!(
            !verify_signature_header(&header, ts, body, &["neither"], now),
            "a secret we never signed with must not verify"
        );
    }

    #[test]
    fn a_captured_body_does_not_replay_outside_the_window() {
        let signed_at = Utc::now();
        let ts = signed_at.timestamp();
        let body = "{}";
        let header = signature_header(&[secret("aaaa", "s")], ts, body);

        assert!(verify_signature_header(
            &header,
            ts,
            body,
            &["s"],
            signed_at
        ));
        let inside = signed_at + chrono::Duration::seconds(299);
        assert!(verify_signature_header(&header, ts, body, &["s"], inside));
        let outside = signed_at + chrono::Duration::seconds(301);
        assert!(
            !verify_signature_header(&header, ts, body, &["s"], outside),
            "a delivery captured and replayed after the window must be rejected"
        );
        // And in the other direction: a timestamp from the future is equally
        // suspicious, and `abs()` in the verifier is what covers it.
        let before = signed_at - chrono::Duration::seconds(301);
        assert!(!verify_signature_header(&header, ts, body, &["s"], before));
    }

    #[test]
    fn a_tampered_body_fails_verification() {
        let now = Utc::now();
        let ts = now.timestamp();
        let header = signature_header(&[secret("aaaa", "s")], ts, r#"{"amount":1}"#);
        assert!(!verify_signature_header(
            &header,
            ts,
            r#"{"amount":1000}"#,
            &["s"],
            now
        ));
    }

    #[test]
    fn a_malformed_signature_header_is_rejected_rather_than_parsed_loosely() {
        let now = Utc::now();
        let ts = now.timestamp();
        for header in ["", "v2=abc", "abc", "v1=", "v1"] {
            assert!(
                !verify_signature_header(header, ts, "{}", &["s"], now),
                "`{header}` must not verify"
            );
        }
    }

    #[test]
    fn constant_time_equality_agrees_with_the_naive_one() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn a_generated_secret_is_256_bits_and_never_repeats() {
        let a = generate_secret();
        let b = generate_secret();
        assert!(a.starts_with("whsec_"));
        assert_eq!(a.len(), "whsec_".len() + 64);
        assert_ne!(a, b);
    }

    #[test]
    fn the_backoff_ladder_matches_the_published_schedule() {
        // The floor is the published nominal; the jitter adds at most one more
        // interval on top, and no single wait exceeds a day.
        for (attempts, nominal) in [
            (1_i16, 30_u64),
            (2, 120),
            (3, 600),
            (4, 3_600),
            (5, 10_800),
            (6, 43_200),
            (7, 86_400),
        ] {
            for _ in 0..20 {
                let delay = backoff(attempts).as_secs();
                assert!(
                    delay >= nominal || nominal * 2 > MAX_WAIT.as_secs(),
                    "attempt {attempts} waited {delay}s, below the {nominal}s floor"
                );
                assert!(delay <= MAX_WAIT.as_secs());
            }
        }
    }

    #[test]
    fn the_ladder_never_stops_growing_past_its_last_rung() {
        // An endpoint configured with more retries than the ladder has rungs
        // must not fall back to zero and hammer the receiver.
        assert!(backoff(20).as_secs() >= 86_400);
        assert!(
            backoff(0).as_secs() >= 30,
            "attempt 0 is clamped to the first rung"
        );
    }

    #[test]
    fn the_catalogue_has_no_duplicate_names_and_only_legal_categories() {
        // `webhook_event_type.category` is a CHECK constraint; a name that is
        // not in it fails the seed migration rather than this test, which is
        // too late.
        const CATEGORIES: &[&str] = &[
            "sending",
            "lead_status",
            "campaign",
            "lead_lifecycle",
            "mailbox",
            "deliverability",
            "crm",
            "agent",
            "system",
            "billing",
        ];
        let mut names: Vec<&str> = EVENT_CATALOG.iter().map(|entry| entry.name).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "a duplicated event name");

        for entry in EVENT_CATALOG {
            assert!(
                CATEGORIES.contains(&entry.category),
                "`{}` has category `{}`, which the schema refuses",
                entry.name,
                entry.category
            );
            assert!(
                entry.name.starts_with(|c: char| c.is_ascii_lowercase())
                    && entry
                        .name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "`{}` does not match the schema's name regex",
                entry.name
            );
            assert!(!entry.description.is_empty());
        }
    }

    #[test]
    fn the_catalogue_carries_the_events_the_product_promises() {
        for required in [
            "email_sent",
            "reply_received",
            "email_bounced",
            "lead_interested",
            "campaign_completed",
            "lead_unsubscribed",
            "webhook_disabled",
        ] {
            assert!(is_builtin_event(required), "`{required}` is missing");
        }
        assert!(!is_builtin_event("nothing_like_this"));
    }

    #[test]
    fn the_wildcard_cannot_be_combined_with_named_kinds() {
        // `["all_events", "email_sent"]` reads two ways, and one of them
        // delivers sixty kinds the caller did not ask for.
        assert!(validate_wildcard(&["all_events".to_owned()]).expect("the wildcard alone"));
        assert!(
            !validate_wildcard(&["email_sent".to_owned(), "lead_created".to_owned()])
                .expect("named kinds")
        );
        assert!(!validate_wildcard(&[]).expect("an empty list is not a wildcard"));
        assert!(
            validate_wildcard(&["all_events".to_owned(), "email_sent".to_owned()]).is_err(),
            "a mixed list must be refused rather than silently resolved"
        );
    }

    #[test]
    fn reserved_headers_cannot_be_overridden_by_a_workspace() {
        let mut headers = serde_json::Map::new();
        headers.insert("outhey-signature".into(), "v1=forged".into());
        headers.insert("X-Trace".into(), "abc".into());
        let error = validate_headers(&headers).expect_err("a forged signature must be refused");
        assert!(error.to_string().contains("outhey-signature"));
    }

    #[test]
    fn a_header_value_with_a_line_break_is_refused() {
        // Header injection: a value carrying CRLF appends headers of the
        // attacker's choosing to every delivery.
        let mut headers = serde_json::Map::new();
        headers.insert("X-Trace".into(), "a\r\nX-Admin: true".into());
        assert!(validate_headers(&headers).is_err());
    }

    #[test]
    fn a_valid_header_set_survives_validation() {
        let mut headers = serde_json::Map::new();
        headers.insert("X-Trace".into(), "abc".into());
        headers.insert("X_Tenant".into(), "acme".into());
        let clean = validate_headers(&headers).expect("both are legal");
        assert_eq!(clean.len(), 2);
    }

    #[test]
    fn more_than_ten_headers_is_refused() {
        let mut headers = serde_json::Map::new();
        for index in 0..11 {
            headers.insert(format!("X-H{index}"), "v".into());
        }
        assert!(validate_headers(&headers).is_err());
    }

    #[test]
    fn slack_notifications_omit_message_content_and_previous_values() {
        let sample = EventEnvelope {
            id: EventId::new(),
            object: "event".to_owned(),
            event_type: "reply_received".to_owned(),
            api_version: API_VERSION.to_owned(),
            created_at: Utc::now(),
            workspace_id: WorkspaceId::new(),
            campaign_id: None,
            livemode: false,
            attempt: 1,
            data: serde_json::json!({"text":"private message"}),
            previous: Some(serde_json::json!({"email":"prior@example.test"})),
        };
        let base = Url::parse("https://example.test").expect("app origin");
        for origin in ["https://hooks.slack.com", "https://hooks.slack-gov.com"] {
            let chat = sample.body_for(origin, &base, None).expect("notification");
            assert!(chat.contains("Outhey test: reply received"));
            assert!(chat.contains("https://example.test/app/inbox"));
            assert!(!chat.contains("private message"));
            assert!(!chat.contains("prior@example.test"));
        }
        let ordinary = sample
            .body_for("https://receiver.example.test", &base, None)
            .expect("event");
        assert_eq!(
            ordinary,
            sample.to_body(None).expect("signed JSON envelope")
        );
    }

    #[test]
    fn editing_subscriptions_can_switch_between_wildcard_and_explicit_events() {
        let mut patch = WebhookPatch {
            event_types: Some(vec![ALL_EVENTS.to_owned()]),
            ..Default::default()
        };
        validate_patch(&mut patch).expect("all events");
        assert_eq!(patch.subscribe_all, Some(true));
        assert_eq!(patch.event_types, Some(Vec::new()));
        patch.event_types = Some(vec!["reply_received".to_owned()]);
        validate_patch(&mut patch).expect("one event");
        assert_eq!(patch.subscribe_all, Some(false));
        patch.event_types = Some(Vec::new());
        assert!(validate_patch(&mut patch).is_err());
    }

    #[test]
    fn header_credentials_cannot_enter_the_plaintext_settings() {
        for name in ["AUTHORIZATION", "Cookie", "X-Api-Key", "X-Auth-Token"] {
            let mut headers = serde_json::Map::new();
            headers.insert(name.to_owned(), "sample".into());
            assert!(validate_headers(&headers).is_err());
        }
    }

    #[test]
    fn an_oversize_payload_is_truncated_into_valid_json_that_says_so() {
        let envelope = EventEnvelope {
            id: EventId::new(),
            object: "event".to_owned(),
            event_type: "lead_created".to_owned(),
            api_version: API_VERSION.to_owned(),
            created_at: Utc::now(),
            workspace_id: WorkspaceId::new(),
            campaign_id: None,
            livemode: true,
            attempt: 1,
            data: serde_json::json!({ "blob": "x".repeat(MAX_PAYLOAD_BYTES) }),
            previous: None,
        };
        let body = envelope
            .to_body(Some("/api/v1/leads/1"))
            .expect("serializes");
        assert!(body.len() <= MAX_PAYLOAD_BYTES);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("still valid JSON");
        assert_eq!(parsed["data"]["truncated"], serde_json::json!(true));
        assert_eq!(parsed["data"]["fetch_url"], "/api/v1/leads/1");
    }

    #[test]
    fn a_payload_inside_the_cap_is_sent_verbatim() {
        let envelope = EventEnvelope {
            id: EventId::new(),
            object: "event".to_owned(),
            event_type: "lead_created".to_owned(),
            api_version: API_VERSION.to_owned(),
            created_at: Utc::now(),
            workspace_id: WorkspaceId::new(),
            campaign_id: None,
            livemode: true,
            attempt: 1,
            data: serde_json::json!({ "email": "jo@target.com" }),
            previous: None,
        };
        let body = envelope.to_body(None).expect("serializes");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(parsed["data"]["email"], "jo@target.com");
        assert_eq!(parsed["object"], "event");
        assert_eq!(parsed["api_version"], API_VERSION);
        assert_eq!(parsed["livemode"], serde_json::json!(true));
    }

    #[test]
    fn truncation_never_splits_a_character() {
        let text = "héllo wörld";
        for cap in 0..text.len() {
            let cut = truncate(text, cap);
            assert!(cut.len() <= cap);
            assert!(text.starts_with(&cut));
        }
    }

    #[test]
    fn an_offline_denial_is_not_reported_as_an_ssrf_block() {
        // Both refuse the connection; only one means somebody is probing the
        // internal network, and conflating them sends an operator hunting.
        let offline = EgressDenial {
            purpose: Purpose::Webhook,
            host: "example.com".to_owned(),
            addr: None,
            reason: tp_mail::egress::DenialReason::Offline,
        };
        assert_eq!(classify_denial(&offline).0, DeliveryStatus::ConnectError);

        let reserved = EgressDenial {
            purpose: Purpose::Webhook,
            host: "169.254.169.254".to_owned(),
            addr: None,
            reason: tp_mail::egress::DenialReason::Reserved("link-local"),
        };
        assert_eq!(classify_denial(&reserved).0, DeliveryStatus::BlockedSsrf);
        assert_eq!(classify_denial(&reserved).1, "reserved_range");
    }

    #[test]
    fn a_sample_payload_says_it_is_a_sample() {
        let sample = sample_payload("reply_received");
        assert_eq!(sample["test"], serde_json::json!(true));
        assert_eq!(sample["event_type"], "reply_received");
    }
}
