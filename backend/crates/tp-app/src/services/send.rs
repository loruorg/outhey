//! **Transmission.** The code that turns a claimed `scheduled_send` row into
//! bytes on a socket, and the socket's answer into a row the product can stand
//! behind.
//!
//! Everything below the seam already existed: `tp_mail::mime` builds the
//! message, `tp_mail::dkim` signs it, `tp_mail::smtp` speaks the conversation
//! and records it verbatim, `tp_db::repo::scheduled_send` holds the lifecycle.
//! This module is the assembly, and it is written around three rules.
//!
//! # 1. A send never reports success it did not earn
//!
//! [`SendingService::mark_sent`] is called from exactly one place: after
//! [`tp_mail::smtp::SmtpConnection::send`] returned `accepted == true`, which
//! means the server answered the terminating dot with a `2xx`. There is no
//! optimistic write, no "assume it worked", and no path that reaches `sent`
//! without a reply code from a real server.
//!
//! # 2. `mark_indeterminate` is not a synonym for failure
//!
//! The discriminator this module uses is **where the conversation stopped**:
//!
//! | Stopped at | What the recipient has | Write |
//! |---|---|---|
//! | connect, TLS, `AUTH` | nothing | `defer` or `mark_failed` — still `claimed`, nothing was sent |
//! | `MAIL FROM`, `RCPT TO`, the `DATA` *command* | nothing; the body was never offered | `mark_failed` |
//! | after the terminating dot, **with** a reply code | nothing; the server said so | `mark_failed` |
//! | after the terminating dot, **without** a reply code | **unknown** | [`SendingService::mark_indeterminate`] |
//!
//! The last row is the one that matters. A timeout or a dropped socket while
//! waiting for the reply to the dot means the message may be in a queue at the
//! far end. Retrying sends a prospect a second copy; marking it failed
//! under-reports a delivery that happened. Neither is true, so neither is
//! written.
//!
//! ## The window that remains
//!
//! **Between the server's `2xx` being read and [`SendingService::mark_sent`]
//! committing, this process can die and the row stays `sending`.** That window
//! cannot be closed from inside one process — there is no transaction spanning
//! a TCP socket and Postgres — so it is made as small and as recoverable as
//! possible instead:
//!
//! * The outcome write is the **first** thing that happens after the reply.
//!   The `send_attempt` row, the transcript and the metrics all come after it.
//! * The Message-ID was appended to `scheduled_send.message_ids` *before* the
//!   first socket write, by [`SendingService::begin_sending`], so the
//!   Sent-folder probe has something to search for.
//! * [`crate::jobs::send_email::SendEmailHandler::on_lease_expiry`] is
//!   `Quarantine`, so the abandoned row is handed to a human rather than
//!   re-run.
//!
//! # 3. The ceiling comes back when nothing went out
//!
//! `SendingService::claim` spends a slot off `mailbox_daily.campaign_sent`
//! inside the claim transaction. Every path here that ends without a message on
//! the wire calls [`SendExecutor::release_mailbox_day`]. Without it a campaign
//! that hits a week of connect failures silently throttles itself to zero and
//! the operator's only evidence is a mailbox that "ran out" at 3 sends a day.
//!
//! **A slot is not released on `sent` and not released on `indeterminate`.**
//! Returning it on an indeterminate outcome would let the mailbox exceed its
//! real ceiling in exactly the case where a message probably did go out.
//!
//! # 4. A refusal the conversation itself carried is a bounce, recorded here
//!
//! A `5xx` at `RCPT TO` is a bounce that is **known at send time**, and no DSN
//! will ever arrive for it: the receiver refused the recipient inside the
//! sending conversation, so there is no failed delivery to report back. If this
//! module does not write the row, nothing ever does — the bounce rate stays
//! structurally zero and the auto-pause that rate exists to trigger can never
//! fire.
//!
//! So every refusal that [`in_band_refusals`] calls definite becomes a
//! `bounce` row with `source = 'smtp_reply'` and
//! `correlation_method = 'in_band'`, and then its consequence is applied: a
//! hard bounce suppresses the address, a soft one re-slots the send onto the
//! next delay in `tp_domain::bounce::policy::soft_retry_delay_secs`.
//!
//! **The judgement is not made here.** `tp_domain::smtp::classify` decides what
//! the receiver said and `tp_db::repo::bounce::schema_class` translates that
//! into the column vocabulary; this module supplies evidence and applies
//! consequences. A verdict those two decline to call a bounce writes no row.
//!
//! # 5. Telemetry never costs a delivery
//!
//! This module embeds three things into the message: the RFC 8058
//! `List-Unsubscribe` pair, click-tracked links, and — only when the workspace
//! and the campaign both ask for it — the open pixel. Every one of them is
//! minted from `tp_db::crypto::token`, every one needs either a keyring or a
//! database round trip, and **not one of them may fail a send.**
//!
//! [`SendExecutor::embed_tracking`] therefore returns a message either way. A
//! keyring that is absent, a `tracked_link` row that will not write, a tracking
//! domain that is not live yet — each degrades to the un-tracked form and
//! pushes a warning onto [`SendReport::warnings`]. The prospect receiving the
//! message matters more than the pixel, and none of this happens anywhere near
//! the socket: it is all done during assembly, before the first dial, so the
//! indeterminate window between the `2xx` and the row update does not grow by a
//! single query for the sake of analytics.
//!
//! ## Open tracking is off unless *both* switches are on
//!
//! `campaign_policy.open_tracking` defaults to `false` and
//! `workspace_preference.disable_open_tracking_globally` defaults to `true`.
//! A workspace with no preference row has never chosen, and absence reads as
//! disabled. Apple Mail Privacy Protection pre-fetches every image and Gmail's
//! proxy fetches once on delivery, so an "open" is a machine more often than a
//! person; the README says open rate is unreliable for that reason and this
//! module does not quietly make the number look alive.
//!
//! ## The line this module does not cross
//!
//! [`classify_wire`] separates a refusal **with** a reply code from a
//! conversation that went quiet **after** the body. Only the first is recorded.
//! Recording the second would pause a campaign over a dropped TCP connection
//! and — worse — suppress a prospect who is perfectly reachable, on evidence
//! that says nothing about them at all. The post-dot silence is
//! [`SendingService::mark_indeterminate`]'s and it is left alone.

use std::sync::{Arc, OnceLock};
use std::time::Duration as StdDuration;

#[path = "composed.rs"]
pub(super) mod composed;

use chrono::{DateTime, NaiveDate, Utc};
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use tp_db::DbError;
use tp_db::crypto::master::Keyring;
use tp_db::crypto::token;
use tp_db::queue::enqueue::enqueue;
use tp_db::repo::bounce as bounce_repo;
use tp_db::repo::bounce::{NewBounce, SchemaClass};
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::domain as domain_repo;
use tp_db::repo::lead as lead_repo;
use tp_db::repo::mailbox as mailbox_repo;
use tp_db::repo::mailbox::CredentialPurpose;
use tp_db::repo::message_event as message_event_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::repo::tracked_link as tracked_link_repo;
use tp_db::repo::tracking_domain as tracking_domain_repo;
use tp_domain::bounce::policy::soft_retry_delay_secs;
use tp_domain::ids::{
    BounceId, CampaignId, LeadId, MailboxId, ScheduledSendId, SequenceVariantId, WorkspaceId,
};
use tp_domain::sequence::mergetag::{RenderContext, TemplateError, render_body, render_subject};
use tp_domain::smtp::classify::{Stage, Verdict};
use tp_domain::smtp::status::EnhancedStatus;
use tp_mail::dkim::{SignerOptions, SigningKey, sign_with_all};
use tp_mail::lettre::address::Envelope;
use tp_mail::mime::{Mailbox, OneClickUnsubscribe, OutboundMessage, mint_message_id};
use tp_mail::smtp::transcript::SmtpTranscript;
use tp_mail::smtp::{
    PoolLimits, Security, SendOutcome, SmtpCredentials, SmtpEndpoint, SmtpPool, SmtpTransport, auth,
};

use crate::AppCtx;
use crate::jobs::mailbox_probe::{KeyringOpener, SecretOpener, UnavailableOpener};
use crate::jobs::send_email::campaign_tick::send_job;
use crate::services::campaign::parse_tz;
use crate::services::domain::egress_guard;
use crate::services::mailbox::mail_tls;
use crate::services::sending::{Deferral, SendingService, SentAttribution};
// The merge-tag catalogue. `render_context` fills exactly the names this module
// validates a template against; see `BUILTIN_READERS`.
use crate::services::sequence;
use crate::services::suppression::{NewEntry, SuppressionService};
use crate::services::workspace::Tenant;

/// How long a worker will queue for a per-host connection slot.
///
/// Short on purpose: a worker blocked on a saturated provider is a worker not
/// draining the rest of the queue, and the send it is holding has a lease.
const POOL_WAIT: StdDuration = StdDuration::from_secs(20);

/// The budget for one whole SMTP conversation.
///
/// Inside `SendEmailHandler::max_runtime` (2 minutes) with room for the claim
/// reads and the outcome write on either side.
const CONVERSATION_TIMEOUT: StdDuration = StdDuration::from_secs(75);

/// The longest server response text stored on a row.
///
/// `scheduled_send.last_smtp_response` has a 512-character check and
/// `send_attempt.smtp_response` a 2048-character one; this is the smaller.
const MAX_RESPONSE: usize = 512;

// ─────────────────────────────────────────────────────────────────────────────
// The public URL shapes that go into sent mail
// ─────────────────────────────────────────────────────────────────────────────
//
// These four strings appear inside messages that will sit in archives for
// years, so they are fixed: a link posted in 2026 has to resolve in 2030. They
// are the paths `tp_api::public::track` and `tp_api::public::unsubscribe`
// mount, restated here because `tp-app` cannot depend on `tp-api` — that edge
// is why the token primitive itself now lives in `tp_db::crypto::token`, which
// both sides can see.
//
// The restatement is not left to trust. `tests/tracking_embed_urls.rs` links
// both crates and asserts each constant equals the one the router serves, and
// that each URL this module mints is byte-identical to the one the matching
// `tp_api` path helper would produce; a drift would be a dead link in
// somebody's inbox and nothing else would catch it.

/// The open pixel's path prefix. Equals `tp_api::public::track::OPEN_PREFIX`.
pub const OPEN_PREFIX: &str = "/o/";

/// The pixel's suffix, so a client that decides what to pre-fetch by extension
/// reads it as an image. Equals `tp_api::public::track::OPEN_SUFFIX`.
pub const OPEN_SUFFIX: &str = ".gif";

/// The click redirect's path prefix. Equals
/// `tp_api::public::track::CLICK_PREFIX`.
pub const CLICK_PREFIX: &str = "/c/";

/// The one-click unsubscribe path prefix. Equals
/// `tp_api::public::unsubscribe::UNSUBSCRIBE_PREFIX`.
pub const UNSUBSCRIBE_PREFIX: &str = "/u/";

/// The four ids every token this module mints is scoped to.
///
/// Carried as one value rather than four arguments because the three minting
/// helpers below take the same set and a transposed pair of uuids would produce
/// a token that verifies and attributes to the wrong lead.
#[derive(Debug, Clone, Copy)]
pub struct TrackingIds {
    /// The campaign. The `target` of an open and of an unsubscribe token.
    pub campaign: CampaignId,
    /// The send the URL is embedded in.
    pub send: ScheduledSendId,
    /// The recipient.
    pub lead: LeadId,
    /// The variant whose body is being rewritten. Half of a `tracked_link`
    /// slot key; never inside a token.
    pub variant: SequenceVariantId,
}

/// What tracking actually put into one message.
#[derive(Debug, Default)]
struct Embedded {
    /// The plain-text part, links rewritten if any were.
    text_body: Option<String>,
    /// The HTML part, links rewritten and pixel appended if either happened.
    html_body: Option<String>,
    /// The RFC 8058 pair, when one was minted.
    unsubscribe: Option<OneClickUnsubscribe>,
    /// How many distinct URLs were swapped for a redirect.
    links_rewritten: usize,
    /// Whether the open pixel is in the HTML part.
    pixel: bool,
}

/// The `List-Unsubscribe` `https:` URI for one send.
///
/// The claim is built exactly as `tp_api::public::unsubscribe::unsubscribe_path`
/// builds it — same kind, same slots — because that is the function whose
/// verifier has to accept this token.
#[must_use]
pub fn unsubscribe_url(
    keyring: &Keyring,
    base: &str,
    workspace: WorkspaceId,
    ids: TrackingIds,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = token::Claim::new(
        token::Kind::Unsubscribe,
        workspace,
        ids.send.as_uuid(),
        ids.lead.as_uuid(),
        ids.campaign.as_uuid(),
        now,
    );
    let minted = token::mint(Some(keyring), &claim)?;
    Some(format!("{base}{UNSUBSCRIBE_PREFIX}{minted}"))
}

/// The open pixel's URL for one send. Mirrors `tp_api::public::track::open_path`.
#[must_use]
pub fn open_url(
    keyring: &Keyring,
    base: &str,
    workspace: WorkspaceId,
    ids: TrackingIds,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = token::Claim::new(
        token::Kind::Open,
        workspace,
        ids.send.as_uuid(),
        ids.lead.as_uuid(),
        ids.campaign.as_uuid(),
        now,
    );
    let minted = token::mint(Some(keyring), &claim)?;
    Some(format!("{base}{OPEN_PREFIX}{minted}{OPEN_SUFFIX}"))
}

/// The click redirect for one `tracked_link`. Mirrors
/// `tp_api::public::track::click_path`.
///
/// The `target` slot is the `tracked_link` id and **not** the campaign: the
/// destination is read out of that row, which is what keeps the redirector from
/// being an open redirect.
#[must_use]
pub fn click_url(
    keyring: &Keyring,
    base: &str,
    workspace: WorkspaceId,
    ids: TrackingIds,
    tracked_link: uuid::Uuid,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = token::Claim::new(
        token::Kind::Click,
        workspace,
        ids.send.as_uuid(),
        ids.lead.as_uuid(),
        tracked_link,
        now,
    );
    let minted = token::mint(Some(keyring), &claim)?;
    Some(format!("{base}{CLICK_PREFIX}{minted}"))
}

/// The process-wide SMTP connection pool.
///
/// `AppCtx` has no seam for a mail transport — WP-01 deliberately left one out
/// — and a pool constructed per job is not a pool. A `OnceLock` gives the
/// reuse and the per-host concurrency ceiling their actual scope, which is the
/// process, and this module is the only sender in it.
static SMTP_POOL: OnceLock<SmtpPool> = OnceLock::new();

/// The shared pool.
fn smtp_pool() -> &'static SmtpPool {
    SMTP_POOL.get_or_init(|| SmtpPool::new(PoolLimits::default()))
}

// ═════════════════════════════════════════════════════════════════════════════
// Errors and outcomes
// ═════════════════════════════════════════════════════════════════════════════

/// Why an execution could not be carried out at all.
///
/// These are faults of *ours* — a missing row, an unreadable configuration, a
/// message that would not build. None of them means a message was sent, and
/// each one releases the reserved ceiling before it propagates.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),

    /// A row the send depends on is gone.
    #[error("{0}")]
    Missing(&'static str),

    /// The instance is not configured to send: no egress guard, no TLS roots.
    #[error("{0}")]
    Configuration(String),

    /// The message could not be built or signed.
    #[error("{0}")]
    Content(String),

    /// A merge tag had no value for this lead and no fallback, so the message
    /// was not assembled.
    ///
    /// Its own variant, and its own code, because it is the one failure here
    /// that is about the **data** rather than about the instance. Everything
    /// else in this enum is something an operator fixes by repairing the
    /// product's configuration; this one is fixed by filling a column on one
    /// lead or by writing a fallback in the copy, and those are different
    /// people on different days. Folded into
    /// [`SendError::Content`](Self::Content) it was indistinguishable from "the
    /// MIME would not build" in the failed row and in
    /// `outhey_send_not_attempted_total`, which meant the most common
    /// content-shaped failure had no way to be counted.
    ///
    /// The reasoning for holding the send rather than mailing the hole is on
    /// [`render_context`]. design-api.md §4.10.11 also names a *lead state*
    /// `blocked_missing_variable`; that state does not exist in this schema and
    /// this variant does not invent it — the code below is a failure code on the
    /// send, not a lead state.
    #[error("{0}")]
    MissingVariable(String),
}

impl SendError {
    /// A stable machine code, for the failure JSON and for metrics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Db(_) => "send_db_error",
            Self::Missing(_) => "send_row_missing",
            Self::Configuration(_) => "send_not_configured",
            Self::Content(_) => "send_content_invalid",
            Self::MissingVariable(_) => "send_blocked_missing_variable",
        }
    }
}

/// Turn a render failure into the send failure that names it honestly.
///
/// The split is [`TemplateError::Render`], which the domain raises only when a
/// template parsed and then a tag had no value and no fallback. Anything else
/// out of the renderer is copy that does not parse, which is a different repair.
fn render_failure(slot: &str, error: &TemplateError) -> SendError {
    let sentence = format!("the {slot} would not render: {error}");
    match error {
        TemplateError::Render(_) => SendError::MissingVariable(sentence),
        _ => SendError::Content(sentence),
    }
}

/// Where the send ended up.
///
/// Deliberately four variants and not three: `NotAttempted` and `Failed` are
/// both "no message", but only one of them consumed a connection, and an
/// operator triaging a stalled campaign needs to tell them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// A real server answered the terminating dot with a `2xx`.
    Sent {
        /// The final reply code.
        smtp_code: Option<i32>,
        /// The final reply text.
        response: String,
    },
    /// Definitely not delivered, and we know why.
    Failed {
        /// A stable machine code.
        code: String,
        /// The operator-facing sentence, including the enhanced status meaning.
        message: String,
        /// The final reply code, when there was one.
        smtp_code: Option<i32>,
        /// Whether the classification says another attempt could work.
        retryable: bool,
    },
    /// The server may or may not have the message. **Never guessed at.**
    Indeterminate {
        /// A stable machine code.
        code: String,
        /// What was and was not observed.
        message: String,
    },
    /// Nothing reached a socket.
    NotAttempted {
        /// A stable machine code.
        code: String,
        /// Why.
        message: String,
    },
}

impl Disposition {
    /// The word the metrics and the logs use.
    #[must_use]
    pub const fn discriminator(&self) -> &'static str {
        match self {
            Self::Sent { .. } => "sent",
            Self::Failed { .. } => "failed",
            Self::Indeterminate { .. } => "indeterminate",
            Self::NotAttempted { .. } => "not_attempted",
        }
    }

    /// Did a message reach a recipient, as far as anyone can tell?
    #[must_use]
    pub const fn is_sent(&self) -> bool {
        matches!(self, Self::Sent { .. })
    }

    /// Is the outcome genuinely unknown?
    #[must_use]
    pub const fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Indeterminate { .. })
    }

    /// Should the reserved ceiling slot go back?
    ///
    /// **Only when nothing went out and nothing might have.** An indeterminate
    /// outcome keeps its slot: the message probably left, and handing the slot
    /// back would let the mailbox exceed its real ceiling on the one day it
    /// most matters.
    #[must_use]
    pub const fn releases_ceiling(&self) -> bool {
        matches!(self, Self::Failed { .. } | Self::NotAttempted { .. })
    }
}

/// What one execution did, in full.
#[derive(Debug, Clone)]
pub struct SendReport {
    /// Where it ended up.
    pub disposition: Disposition,
    /// The `Message-ID` that was minted, if the run got that far. Bare — no
    /// angle brackets — which is the spelling `send_attempt.mime_message_id`
    /// and `scheduled_send.message_ids` both carry, so the two join.
    pub message_id: Option<String>,
    /// The `send_attempt` row, when one was written.
    pub attempt_id: Option<uuid::Uuid>,
    /// Whether the reserved mailbox-day slot was handed back.
    pub ceiling_released: bool,
    /// Whether a transcript row was stored.
    pub transcript_stored: bool,
    /// Whether the bytes on the wire carried a DKIM signature.
    pub dkim_signed: bool,
    /// Observations that are not failures but that an operator should see.
    pub warnings: Vec<String>,
}

// ═════════════════════════════════════════════════════════════════════════════
// The request
// ═════════════════════════════════════════════════════════════════════════════

/// What the handler hands the executor.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    /// The campaign, for policy and attribution.
    pub campaign_id: CampaignId,
    /// The mailbox the rotation chose and the claim reserved against.
    pub mailbox_id: MailboxId,
    /// **The same string the claim used.** The ceiling was spent against a
    /// local day computed from this zone, and a release computed from a
    /// different one would credit a different row.
    pub limit_reset_tz: String,
}

// ═════════════════════════════════════════════════════════════════════════════
// The executor
// ═════════════════════════════════════════════════════════════════════════════

/// Assembles, signs, transmits and records one claimed send.
#[derive(Debug, Clone)]
pub struct SendExecutor {
    ctx: AppCtx,
}

impl SendExecutor {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock. Never `Utc::now()`.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// Run one claimed send to a recorded conclusion.
    ///
    /// Returns `Err` only for faults that left the row untouched *and* nothing
    /// on the wire; the caller may then treat the job as retryable. Everything
    /// that reached a socket comes back as an `Ok(SendReport)` whose
    /// disposition is the truth about it.
    pub async fn execute(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &ExecutionRequest,
    ) -> Result<SendReport, SendError> {
        let now = self.now();
        let tz = parse_tz(&request.limit_reset_tz)
            .map_err(|error| SendError::Configuration(error.to_string()))?;
        // Captured once. A send that claims at 23:59:59 local and fails at
        // 00:00:01 releases against the day it was claimed on, which is the
        // day the slot was actually taken from.
        let local_day = now.with_timezone(&tz).date_naive();

        let assembled = match self.assemble(tenant, claim, request).await {
            Ok(assembled) => assembled,
            Err(error) => {
                // Nothing reached a socket. Give the slot back, then record the
                // failure against the claim — `claimed → failed` is the
                // transition the schema names "render or validation failed
                // before any connection".
                let released = self
                    .release_mailbox_day(tenant, request.mailbox_id, local_day)
                    .await;
                self.write_failed(tenant, claim, error.code(), &error.to_string(), None)
                    .await;
                metrics::counter!(
                    "outhey_send_not_attempted_total",
                    "code" => error.code(),
                )
                .increment(1);
                return Ok(SendReport {
                    disposition: Disposition::NotAttempted {
                        code: error.code().to_owned(),
                        message: error.to_string(),
                    },
                    message_id: None,
                    attempt_id: None,
                    ceiling_released: released,
                    transcript_stored: false,
                    dkim_signed: false,
                    warnings: Vec::new(),
                });
            }
        };

        let delivery = Delivery {
            mailbox_id: request.mailbox_id,
        };
        self.transmit(tenant, claim, &delivery, local_day, assembled)
            .await
    }

    // ── assembly ────────────────────────────────────────────────────────────

    /// Read every row the message needs and render it.
    ///
    /// Everything is read here, at claim time, and nothing is carried in the
    /// job payload: a payload that held the rendered body would be a snapshot,
    /// and a snapshot goes stale between planning and running.
    #[allow(
        clippy::too_many_lines,
        reason = "one message is assembled from eight rows and the order of the reads is the order the failures must be reported in; splitting it would scatter the refusals"
    )]
    async fn assemble(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &ExecutionRequest,
    ) -> Result<Assembled, SendError> {
        let workspace = tenant.workspace_id;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;

        let row = send_repo::find(&mut conn, workspace, claim.send_id)
            .await?
            .ok_or(SendError::Missing("the scheduled send row is gone"))?;
        let mailbox = mailbox_repo::find(&mut conn, workspace, request.mailbox_id)
            .await?
            .ok_or(SendError::Missing("the sending mailbox is gone"))?;
        let policy = campaign_repo::require_policy(&mut conn, workspace, request.campaign_id)
            .await
            .map_err(|_| SendError::Missing("the campaign policy is gone"))?;

        let blockers = mailbox.sending_blockers(self.now());
        if let Some(blocker) = blockers.first() {
            return Err(SendError::Configuration(format!(
                "this mailbox cannot send right now: {blocker}"
            )));
        }

        let lead_id = row
            .lead_id
            .ok_or(SendError::Missing("this send has no lead"))?;
        let lead = lead_repo::find(&mut conn, workspace, lead_id)
            .await?
            .ok_or(SendError::Missing("the lead is gone"))?;
        let recipient = lead
            .email
            .clone()
            .or_else(|| lead.email_normalized.clone())
            .filter(|address| address.contains('@'))
            .ok_or(SendError::Missing("the lead has no address to send to"))?;

        // The copy. `variant_id` is drawn at plan time and stored on the row,
        // so the message that goes out is the variant the plan committed to
        // rather than a fresh draw that would corrupt the split.
        let variant_id = row
            .variant_id
            .ok_or(SendError::Missing("this send has no variant"))?;
        let copy = variant_content(&mut conn, workspace, variant_id)
            .await?
            .ok_or(SendError::Missing("the variant this send drew is gone"))?;

        // Credentials, opened for the length of this send and no longer.
        let credentials = self
            .open_credentials(&mut conn, workspace, &mailbox)
            .await
            .ok_or_else(|| {
                SendError::Configuration(
                    "this mailbox has no live SMTP credential stored, so nothing was dialled"
                        .to_owned(),
                )
            })?;

        // The signing key, when the sending domain has one.
        let signing = self.load_signing_keys(&mut conn, workspace, &mailbox).await;

        drop(conn);

        // ── render ──────────────────────────────────────────────────────────
        let context = render_context(&lead, &recipient);
        // The seed is the send id: deterministic, so a re-render of the same
        // row picks the same spintax branch rather than a different message.
        let seed = seed_from(claim.send_id.as_uuid());

        let subject_template = copy
            .subject
            .as_deref()
            .ok_or(SendError::Missing("this variant has no subject"))?;
        let subject = render_subject(subject_template, &context, seed)
            .map_err(|error| render_failure("subject", &error))?;
        let text_body = copy
            .body_text
            .as_deref()
            .map(|template| render_body(template, &context, seed))
            .transpose()
            .map_err(|error| render_failure("text body", &error))?;
        let html_body = copy
            .body_html
            .as_deref()
            .map(|template| render_body(template, &context, seed))
            .transpose()
            .map_err(|error| render_failure("HTML body", &error))?;
        if text_body.is_none() && html_body.is_none() {
            return Err(SendError::Missing("this variant has no body"));
        }

        // ── identity and threading ──────────────────────────────────────────
        let sending_domain = mailbox
            .email
            .split_once('@')
            .map_or_else(|| "localhost".to_owned(), |(_, domain)| domain.to_owned());
        let message_id = mint_message_id(&sending_domain);

        // RFC 5322 §3.6.4: References is the parent's chain, then the parent's
        // id. `message_ids` on the row is every id this row ever put on the
        // wire; the *thread's* chain comes from the earlier sends of this lead
        // in this campaign, oldest first.
        let (in_reply_to, references) = if policy.same_thread_followups {
            thread_chain(self.ctx.pool(), tenant, request.campaign_id, lead_id).await
        } else {
            (None, Vec::new())
        };

        let from = match mailbox.sender_name() {
            Some(name) => Mailbox::named(name, mailbox.email.clone()),
            None => Mailbox::new(mailbox.email.clone()),
        };
        let reply_to = policy
            .reply_to_override
            .clone()
            .or_else(|| mailbox.reply_to.clone())
            .map(Mailbox::new)
            .into_iter()
            .collect::<Vec<_>>();

        // ── tracking ────────────────────────────────────────────────────────
        //
        // The pixel, the rewritten links and the opt-out header, each gated on
        // the workspace's own settings and none of them able to fail the send.
        let mut warnings = Vec::new();
        let embedded = self
            .embed_tracking(
                tenant,
                &policy,
                TrackingIds {
                    campaign: request.campaign_id,
                    send: claim.send_id,
                    lead: lead_id,
                    variant: variant_id,
                },
                text_body,
                html_body,
                &mut warnings,
            )
            .await;

        let message = OutboundMessage {
            message_id: message_id.clone(),
            from: Some(from),
            reply_to,
            to: vec![Mailbox::new(recipient.clone())],
            cc: policy.cc.iter().cloned().map(Mailbox::new).collect(),
            subject,
            text_body: embedded.text_body,
            html_body: embedded.html_body,
            in_reply_to,
            references,
            unsubscribe: embedded.unsubscribe,
            // The `Date` header comes from the injected clock, so a
            // frozen-clock test produces a byte-identical message.
            date: Some(self.now().timestamp()),
            ..OutboundMessage::default()
        };

        let raw = message
            .build()
            .map_err(|error| SendError::Content(error.to_string()))?;

        // The envelope is not the header block. `Bcc` recipients are envelope
        // recipients and must never appear in the headers, which is why they
        // are added here and not to `OutboundMessage::bcc`.
        let envelope_from = mailbox.email.clone();
        let mut envelope_to = vec![recipient.clone()];
        envelope_to.extend(policy.cc.iter().cloned());
        envelope_to.extend(policy.bcc.iter().cloned());
        let envelope = build_envelope(&envelope_from, &envelope_to).map_err(SendError::Content)?;

        let endpoint = smtp_endpoint(&mailbox)?;

        Ok(Assembled {
            row,
            recipient,
            message_id,
            raw,
            envelope,
            envelope_from,
            envelope_to,
            endpoint,
            credentials,
            signing,
            warnings,
        })
    }

    // ── tracking ────────────────────────────────────────────────────────────

    /// Put the opt-out header, the tracked links and the open pixel into one
    /// message, to whatever extent this workspace asked for and this instance
    /// can actually deliver.
    ///
    /// **Infallible by construction.** Every step that can go wrong degrades to
    /// the un-tracked form and says why in `warnings`. The bodies come in and
    /// go out; the only question is how much was added to them.
    ///
    /// The order is fixed: links are rewritten before the pixel is appended, so
    /// the pixel's own URL is never a candidate for rewriting.
    async fn embed_tracking(
        &self,
        tenant: &Tenant,
        policy: &campaign_repo::CampaignPolicyRow,
        ids: TrackingIds,
        text_body: Option<String>,
        html_body: Option<String>,
        warnings: &mut Vec<String>,
    ) -> Embedded {
        let mut embedded = Embedded {
            text_body,
            html_body,
            unsubscribe: None,
            links_rewritten: 0,
            pixel: false,
        };

        // Two switches, both of which must say yes, and the workspace-wide one
        // defaults to "disabled". See the module note: this product reports
        // open rate as unreliable, and turning it on to make a dashboard look
        // alive would be the same lie in code.
        let wants_pixel =
            policy.open_tracking && !self.open_tracking_disabled_globally(tenant).await;
        let wants_links = policy.link_tracking;
        let wants_header = policy.insert_unsubscribe_header;
        if !(wants_pixel || wants_links || wants_header) {
            return embedded;
        }

        let Some(keyring) = self.ctx.keyring().map(Arc::as_ref) else {
            warnings.push(
                "this instance has no encryption keyring, so no signed tracking or unsubscribe \
                 URL could be minted and the message went out without them. A List-Unsubscribe \
                 URI this instance cannot verify would tell the recipient they had opted out \
                 without recording it, which is worse than no header at all — so none was \
                 emitted. Configure TP_MASTER_KEY_V1 and the header comes back on the next send."
                    .to_owned(),
            );
            return embedded;
        };

        let now = self.now();
        let workspace = tenant.workspace_id;
        let (base, host_note) = self.tracking_base(tenant, policy).await;

        // ── the opt-out header ──────────────────────────────────────────────
        //
        // First, and independent of everything below: it needs no database, and
        // it is the one of the three that a bulk sender is *required* to carry.
        if wants_header {
            match unsubscribe_url(keyring, &base, workspace, ids, now) {
                Some(https_url) => {
                    embedded.unsubscribe = Some(OneClickUnsubscribe {
                        https_url,
                        // No `mailto:` fallback. RFC 8058 one-click is the
                        // https URI, and this build has no inbound address
                        // that processes an unsubscribe mail — offering one
                        // would advertise a channel nothing reads.
                        mailto: None,
                    });
                }
                None => warnings.push(
                    "the List-Unsubscribe token could not be signed, so no header was emitted. \
                     The message went out; the recipient's only opt-out is a reply, which this \
                     product does honour. Check the keyring."
                        .to_owned(),
                ),
            }
        }

        // ── rewritten links ─────────────────────────────────────────────────
        if wants_links {
            let links = tp_mail::mime::find_links(
                embedded.html_body.as_deref(),
                embedded.text_body.as_deref(),
            );
            if !links.is_empty() {
                let (pairs, notes) = self
                    .tracked_link_pairs(tenant, keyring, &base, ids, &links, now)
                    .await;
                warnings.extend(notes);
                if !pairs.is_empty() {
                    let rewritten = tp_mail::mime::rewrite_links(
                        embedded.html_body.as_deref(),
                        embedded.text_body.as_deref(),
                        &pairs,
                    );
                    embedded.links_rewritten = rewritten.replaced;
                    embedded.html_body = rewritten.html;
                    embedded.text_body = rewritten.text;
                }
            }
        }

        // ── the open pixel ──────────────────────────────────────────────────
        if wants_pixel {
            match embedded.html_body.as_deref() {
                Some(html) => match open_url(keyring, &base, workspace, ids, now) {
                    Some(pixel_url) => {
                        embedded.html_body = Some(tp_mail::mime::embed_pixel(html, &pixel_url));
                        embedded.pixel = true;
                    }
                    None => warnings.push(
                        "the open-pixel token could not be signed, so this message carries no \
                         pixel and its open will not be recorded. The message itself went out \
                         unchanged."
                            .to_owned(),
                    ),
                },
                None => warnings.push(
                    "this campaign has open tracking on and this message has only a plain-text \
                     part, so there is nowhere to put the pixel. Nothing was added and no open \
                     will be recorded for it."
                        .to_owned(),
                ),
            }
        }

        // The tracking host only matters once something is actually pointing at
        // it, so the note is withheld until then — a campaign that emits only a
        // List-Unsubscribe header has changed no visible link and has nothing
        // to answer for.
        if (embedded.links_rewritten > 0 || embedded.pixel)
            && let Some(note) = host_note
        {
            warnings.push(note);
        }

        embedded
    }

    /// The workspace-wide kill switch for open tracking.
    ///
    /// A workspace with no preference row has never chosen and the column's
    /// default is "disabled", so absence reads as disabled. **So does a failed
    /// read**: an unreadable preference is not consent, and the cost of getting
    /// this wrong in the permissive direction is a pixel in a message whose
    /// owner asked for none.
    async fn open_tracking_disabled_globally(&self, tenant: &Tenant) -> bool {
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return true;
        };
        let row: Option<(bool,)> = sqlx::query_as(
            "select disable_open_tracking_globally from workspace_preference \
              where workspace_id = $1",
        )
        .bind(tenant.workspace_id.as_uuid())
        .fetch_optional(&mut *conn)
        .await
        .unwrap_or(None);
        row.is_none_or(|(disabled,)| disabled)
    }

    /// The origin every tracking URL in this message hangs off, and the note
    /// the operator is owed when it is not the one they configured.
    ///
    /// A rewritten link changes the domain the recipient sees, which is a
    /// deliverability cost and the entire reason `/app/tracking-domains`
    /// exists. Falling back to this instance's own host is sometimes the only
    /// working answer — an unissued certificate on the tracking host would make
    /// every link in the message fail to load — but it is never done silently.
    async fn tracking_base(
        &self,
        tenant: &Tenant,
        policy: &campaign_repo::CampaignPolicyRow,
    ) -> (String, Option<String>) {
        let instance = self.ctx.config().public_url_base();

        let Some(id) = policy.tracking_domain_id else {
            let note = format!(
                "this campaign has no tracking domain, so its tracking URLs point at this \
                 instance's own host ({instance}). Recipients see that domain instead of \
                 yours, which costs deliverability and looks like a third party. Add a CNAME'd \
                 host under /app/tracking-domains to keep the link on your own name."
            );
            return (instance, Some(note));
        };

        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            let note = format!(
                "the campaign's tracking domain could not be read, so tracking URLs were \
                 emitted on {instance} instead of it."
            );
            return (instance, Some(note));
        };

        match tracking_domain_repo::find(&mut conn, tenant.workspace_id, id).await {
            Ok(Some(row)) if row.state == "active" => (format!("https://{}", row.hostname), None),
            Ok(Some(row)) => {
                let note = format!(
                    "the campaign's tracking domain {} is '{}' rather than active, so its \
                     certificate cannot be relied on and every tracking URL in this message \
                     was emitted on {instance} instead. Finish verification and the links move \
                     back to your own host on the next send.",
                    row.hostname, row.state
                );
                (instance, Some(note))
            }
            Ok(None) => {
                let note = format!(
                    "the campaign points at a tracking domain that no longer exists, so \
                     tracking URLs were emitted on {instance}. Re-select a host on the campaign."
                );
                (instance, Some(note))
            }
            Err(error) => {
                let note = format!(
                    "the campaign's tracking domain could not be read ({error}), so tracking \
                     URLs were emitted on {instance}."
                );
                (instance, Some(note))
            }
        }
    }

    /// One `(original, replacement)` pair per link that can honestly be
    /// tracked, plus whatever the operator should know about the ones that
    /// could not.
    ///
    /// A link is only rewritten once its `tracked_link` row exists and holds
    /// *this* URL. The redirector reads its destination out of that row, so a
    /// rewritten link with no row behind it is a dead link, and a rewritten
    /// link pointing at a slot some other URL owns is worse than dead — it
    /// sends the recipient somewhere they were not offered.
    async fn tracked_link_pairs(
        &self,
        tenant: &Tenant,
        keyring: &Keyring,
        base: &str,
        ids: TrackingIds,
        links: &[tp_mail::mime::FoundLink],
        now: DateTime<Utc>,
    ) -> (Vec<(String, String)>, Vec<String>) {
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut notes: Vec<String> = Vec::new();

        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            notes.push(
                "no database connection was free to register this message's links, so they went \
                 out un-rewritten and no click will be attributed. The message itself was not \
                 delayed for it."
                    .to_owned(),
            );
            return (pairs, notes);
        };

        let mut occupied = 0_usize;
        let mut failed = 0_usize;

        for (index, link) in links.iter().enumerate() {
            let Ok(link_index) = i32::try_from(index) else {
                break;
            };
            let new = tracked_link_repo::NewTrackedLink {
                id: tracked_link_repo::TrackedLinkId::new(),
                workspace_id: tenant.workspace_id,
                campaign_id: Some(ids.campaign),
                variant_id: Some(ids.variant),
                link_index,
                url: link.url.clone(),
                label: link.label.clone(),
            };
            let wanted = new.url_sha256();

            let Ok(row) = tracked_link_repo::slot(&mut conn, tenant.workspace_id, &new).await
            else {
                failed = failed.saturating_add(1);
                continue;
            };

            // The slot is held by a different URL. That is the personalised-link
            // case — a body whose href carries a merge tag renders differently
            // for every recipient and the schema has one slot for it. Sending
            // the link as the author wrote it is the only honest option; see
            // `tp_db::repo::tracked_link`.
            if row.url_sha256 != wanted {
                occupied = occupied.saturating_add(1);
                continue;
            }

            match click_url(
                keyring,
                base,
                tenant.workspace_id,
                ids,
                row.id.as_uuid(),
                now,
            ) {
                Some(url) => pairs.push((link.url.clone(), url)),
                None => failed = failed.saturating_add(1),
            }
        }

        if occupied > 0 {
            notes.push(format!(
                "{occupied} of this message's {} links were left un-rewritten because the \
                 tracked-link slot for that position already holds a different URL — the usual \
                 cause is a link whose href contains a merge tag, which renders to a different \
                 address for every recipient. Those links work; their clicks are not counted.",
                links.len()
            ));
        }
        if failed > 0 {
            notes.push(format!(
                "{failed} of this message's {} links could not be registered for click \
                 tracking and went out un-rewritten. The message was sent regardless.",
                links.len()
            ));
        }

        (pairs, notes)
    }

    // ── transmission ────────────────────────────────────────────────────────

    /// Sign, connect, send, and write the outcome.
    #[allow(
        clippy::too_many_lines,
        reason = "the order of the writes relative to the socket is the safety argument of this module; splitting it across functions would let a caller run them out of order"
    )]
    async fn transmit(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &Delivery,
        local_day: NaiveDate,
        assembled: Assembled,
    ) -> Result<SendReport, SendError> {
        let mut warnings = assembled.warnings.clone();

        // ── DKIM ────────────────────────────────────────────────────────────
        let (body, dkim_signed, dkim_selector) = match assembled.signing.as_ref() {
            Some(keys) if !keys.keys.is_empty() => {
                match sign_with_all(&keys.keys, &assembled.raw, &SignerOptions::default()) {
                    Ok(signed) => (signed, true, Some(keys.selector.clone())),
                    Err(error) => {
                        // An unsigned message from a domain that publishes a
                        // DKIM record fails DMARC at every major receiver. That
                        // is a refusal, not a warning.
                        let released = self
                            .release_mailbox_day(tenant, request.mailbox_id, local_day)
                            .await;
                        let message = format!(
                            "the message could not be DKIM-signed and was not sent: {error}"
                        );
                        self.write_failed(tenant, claim, "dkim_signing_failed", &message, None)
                            .await;
                        return Ok(SendReport {
                            disposition: Disposition::NotAttempted {
                                code: "dkim_signing_failed".to_owned(),
                                message,
                            },
                            message_id: Some(assembled.message_id),
                            attempt_id: None,
                            ceiling_released: released,
                            transcript_stored: false,
                            dkim_signed: false,
                            warnings,
                        });
                    }
                }
            }
            _ => {
                warnings.push(
                    "no active DKIM key was found for this sending domain, so the message went \
                     out unsigned. Unsigned bulk mail is rejected or filtered by every major \
                     receiver; generate and publish a key before running a campaign."
                        .to_owned(),
                );
                metrics::counter!("outhey_send_unsigned_total").increment(1);
                (assembled.raw.clone(), false, None)
            }
        };

        // ── the evidence row, before the socket ─────────────────────────────
        //
        // `smtp_transcript.send_attempt_id` is a foreign key, so a transcript
        // can only be stored for an attempt that already exists. A rejected
        // `AUTH` is the single most common thing an operator has to debug, and
        // "authentication failed" with no `535` line is not a diagnosis — so
        // the row that lets that transcript be stored is written **before** the
        // first dial, not after a successful one.
        let attempt_id = uuid::Uuid::new_v4();
        let started_at = self.now();
        if let Err(error) = self
            .insert_attempt(
                tenant,
                claim,
                request,
                &assembled,
                attempt_id,
                dkim_signed,
                dkim_selector.as_deref(),
                body.len(),
                started_at,
            )
            .await
        {
            warnings.push(format!(
                "the send_attempt evidence row could not be written ({error}); the send \
                 proceeds and its outcome is on the scheduled_send row, but there will be no \
                 transcript for it"
            ));
        }

        // ── connect ─────────────────────────────────────────────────────────
        //
        // Deliberately **before** `begin_sending`. Connect, TLS and AUTH
        // failures are the common ones, and while the row is still `claimed`
        // the schema permits `claimed → deferred`, which puts the send back in
        // the queue instead of dead-lettering it. Once the row is `sending`
        // the only legal exits are sent, failed and indeterminate.
        let transport = match self.transport().await {
            Ok(transport) => transport,
            Err(error) => {
                // `?` here would skip the release. Nothing was dialled and the
                // slot is still spent, so it has to come back.
                let released = self
                    .release_mailbox_day(tenant, request.mailbox_id, local_day)
                    .await;
                let message = error.to_string();
                self.write_failed(tenant, claim, error.code(), &message, None)
                    .await;
                self.abort_attempt(tenant, attempt_id, error.code(), &message)
                    .await;
                return Ok(SendReport {
                    disposition: Disposition::NotAttempted {
                        code: error.code().to_owned(),
                        message,
                    },
                    message_id: Some(assembled.message_id),
                    attempt_id: Some(attempt_id),
                    ceiling_released: released,
                    transcript_stored: false,
                    dkim_signed,
                    warnings,
                });
            }
        };
        let host_key = assembled.endpoint.pool_key();
        // The reuse key carries the mailbox: two mailboxes on one provider
        // share a host but not a session, and handing an authenticated Gmail
        // connection to a different mailbox would send from the wrong person.
        let session_key = format!("{}|{host_key}", request.mailbox_id.as_uuid());

        let permit = match smtp_pool().acquire(&host_key, POOL_WAIT).await {
            Ok(permit) => permit,
            Err(error) => {
                let released = self
                    .release_mailbox_day(tenant, request.mailbox_id, local_day)
                    .await;
                let message = format!(
                    "no connection slot for {} became free within {}s: {error}",
                    assembled.endpoint.host,
                    POOL_WAIT.as_secs()
                );
                self.write_deferred(tenant, claim, send_repo::DeferReason::ProviderBackoff)
                    .await;
                self.abort_attempt(tenant, attempt_id, "smtp_pool_saturated", &message)
                    .await;
                return Ok(SendReport {
                    disposition: Disposition::NotAttempted {
                        code: "smtp_pool_saturated".to_owned(),
                        message,
                    },
                    message_id: Some(assembled.message_id),
                    attempt_id: Some(attempt_id),
                    ceiling_released: released,
                    transcript_stored: false,
                    dkim_signed,
                    warnings,
                });
            }
        };

        let mut connection = match smtp_pool().take(&session_key).await {
            Some(reused) => reused,
            None => match transport
                .connect(&assembled.endpoint, &assembled.credentials)
                .await
            {
                Ok(fresh) => fresh,
                Err(failure) => {
                    let released = self
                        .release_mailbox_day(tenant, request.mailbox_id, local_day)
                        .await;
                    let report = self
                        .record_connect_failure(
                            tenant,
                            claim,
                            request,
                            &assembled,
                            attempt_id,
                            &failure.transcript,
                            &failure.error,
                            dkim_signed,
                            released,
                            warnings,
                        )
                        .await;
                    drop(permit);
                    return Ok(report);
                }
            },
        };

        // ── the point of no return ──────────────────────────────────────────
        //
        // `begin_sending` appends the Message-ID and takes the row to
        // `sending` — both **before** the first byte of the message leaves,
        // which is what makes `scheduled_send.message_ids` a superset of what
        // was actually sent and therefore searchable by the Sent-folder probe.
        let sending = SendingService::new(self.ctx.clone());
        match sending
            .begin_sending(tenant, claim, &assembled.message_id)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                // Somebody else moved the row. Our fence is stale, so this
                // worker must not put anything on the wire.
                let released = self
                    .release_mailbox_day(tenant, request.mailbox_id, local_day)
                    .await;
                self.abort_attempt(
                    tenant,
                    attempt_id,
                    "claim_lost",
                    "the claim was no longer held when the send was about to start",
                )
                .await;
                drop(permit);
                return Ok(SendReport {
                    disposition: Disposition::NotAttempted {
                        code: "claim_lost".to_owned(),
                        message: "the claim was no longer held when the send was about to start, \
                                  so nothing was transmitted"
                            .to_owned(),
                    },
                    message_id: Some(assembled.message_id),
                    attempt_id: Some(attempt_id),
                    ceiling_released: released,
                    transcript_stored: false,
                    dkim_signed,
                    warnings,
                });
            }
            Err(error) => {
                let released = self
                    .release_mailbox_day(tenant, request.mailbox_id, local_day)
                    .await;
                self.abort_attempt(
                    tenant,
                    attempt_id,
                    "begin_sending_failed",
                    &error.to_string(),
                )
                .await;
                drop(permit);
                return Ok(SendReport {
                    disposition: Disposition::NotAttempted {
                        code: "begin_sending_failed".to_owned(),
                        message: format!(
                            "the row could not be moved to `sending`, so nothing was \
                             transmitted: {error}"
                        ),
                    },
                    message_id: Some(assembled.message_id),
                    attempt_id: Some(attempt_id),
                    ceiling_released: released,
                    transcript_stored: false,
                    dkim_signed,
                    warnings,
                });
            }
        }

        // ── the conversation ────────────────────────────────────────────────
        let sent = tokio::time::timeout(
            CONVERSATION_TIMEOUT,
            connection.send(&assembled.envelope, &body),
        )
        .await;

        // The transcript is taken whether it succeeded or failed. It is the
        // evidence, and a failure with no transcript is the thing this product
        // exists not to ship.
        let outcome = match sent {
            Ok(result) => Wire::Completed(result),
            Err(_) => Wire::TimedOut,
        };
        let transcript = connection.snapshot();
        let verdict = classify_wire(&outcome, &transcript);

        // What the receiver said about the recipients, translated once and
        // here, while the `SendOutcome` is still in hand. A transport-level
        // refusal wrote nothing to a socket and a timeout is our own budget
        // expiring — neither is a receiver's statement about an address, so
        // neither yields a bounce.
        let refusals = match &outcome {
            Wire::Completed(Ok(sent)) => in_band_refusals(sent, &assembled.recipient),
            Wire::Completed(Err(_)) | Wire::TimedOut => Vec::new(),
        };

        // ── the outcome write, first ────────────────────────────────────────
        //
        // Before the transcript row, before the attempt update, before the
        // metrics. Everything after this line is diagnostics; this line is what
        // stops a duplicate.
        // Read off the row the assembly already loaded, not re-queried: the
        // event and the `sent` row must agree about which campaign, step and
        // variant this was, and a second read could see a row somebody edited
        // in between.
        let attribution = SentAttribution {
            send_attempt_id: Some(attempt_id),
            campaign_id: assembled.row.campaign_id,
            step_index: assembled.row.step_index,
            variant_id: assembled.row.variant_id.map(|id| id.as_uuid()),
            mailbox_id: request.mailbox_id,
            lead_id: assembled.row.lead_id,
        };

        let disposition = self
            .commit_outcome(tenant, claim, &attribution, &verdict)
            .await
            .unwrap_or_else(|error| Disposition::Indeterminate {
                code: "outcome_write_failed".to_owned(),
                // The write we could not make is exactly the fact we cannot
                // assert. Reporting failure here would be a guess.
                message: format!(
                    "the SMTP conversation concluded ({}) but its outcome could not be \
                     written: {error}. The row is left for the Sent-folder probe rather \
                     than resolved from a guess.",
                    verdict.summary
                ),
            });

        let released = if disposition.releases_ceiling() {
            self.release_mailbox_day(tenant, request.mailbox_id, local_day)
                .await
        } else {
            false
        };

        // ── the bounce, and its consequence ─────────────────────────────────
        //
        // Gated on `Failed` and nothing else. `commit_outcome` downgrades a
        // failed outcome write to `Indeterminate`, and suppressing an address
        // on the strength of a row we could not write would be a consequence
        // with no record behind it.
        if matches!(disposition, Disposition::Failed { .. }) && !refusals.is_empty() {
            warnings.extend(
                self.record_in_band(
                    tenant,
                    claim,
                    request,
                    &assembled,
                    attempt_id,
                    &transcript.host,
                    // The same attribution the attempt event was stamped with:
                    // numerator and denominator must land in one group.
                    &attribution,
                    &refusals,
                )
                .await,
            );
        }

        // ── evidence ────────────────────────────────────────────────────────
        let transcript_stored = self
            .store_transcript(
                tenant,
                request.mailbox_id,
                attempt_id,
                &transcript,
                &verdict,
                body.len(),
            )
            .await;
        self.finish_attempt(tenant, attempt_id, &verdict, transcript_stored)
            .await;

        if verdict.transcript_looked_unredacted {
            warnings.push(
                "the SMTP transcript was withheld because it appeared to contain credential \
                 material. This is a bug; please report it."
                    .to_owned(),
            );
        }

        // ── the connection ──────────────────────────────────────────────────
        //
        // A session that carried a definite refusal is still usable; one whose
        // outcome is unknown is not, because we do not know what state the
        // far end thinks it is in.
        if disposition.is_sent() || matches!(disposition, Disposition::Failed { .. }) {
            if connection.is_alive().await {
                smtp_pool().put(&session_key, connection).await;
            }
        } else {
            drop(connection.finish().await);
        }
        drop(permit);

        metrics::counter!(
            "outhey_send_outcome_total",
            "disposition" => disposition.discriminator(),
        )
        .increment(1);

        Ok(SendReport {
            disposition,
            message_id: Some(assembled.message_id),
            attempt_id: Some(attempt_id),
            ceiling_released: released,
            transcript_stored,
            dkim_signed,
            warnings,
        })
    }

    /// Write the one row that decides whether a duplicate can happen.
    ///
    /// `attribution` is read on **all three** branches: it is what the `sent`
    /// event — the denominator every protection rule divides by — is stamped
    /// with, and it is passed in rather than derived from the claim because
    /// [`send_repo::Claim`] is a fencing token and knows no campaign.
    ///
    /// # Why every branch counts
    ///
    /// By the time this runs the conversation has happened: `begin_sending`
    /// committed, the envelope went to the socket, and the receiver either
    /// accepted, refused or said nothing intelligible. All three are
    /// *attempts*, and `sent` is the attempt event — see
    /// [`tp_db::repo::message_event`]. Writing it only here on the accepted
    /// branch would make the denominator "sends that did not fail", and the
    /// bounce rate over that denominator overstates and can exceed 100%.
    ///
    /// The pre-conversation failures do **not** come through here. A connect,
    /// `AUTH` or assembly failure goes to `write_failed`, which passes no
    /// attribution because nothing was ever offered to a receiver.
    async fn commit_outcome(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        attribution: &SentAttribution,
        verdict: &WireVerdict,
    ) -> Result<Disposition, crate::services::campaign::CampaignError> {
        let sending = SendingService::new(self.ctx.clone());
        match &verdict.kind {
            WireKind::Accepted => {
                sending
                    .mark_sent(
                        tenant,
                        claim,
                        attribution,
                        None,
                        verdict.smtp_code,
                        Some(&truncate(&verdict.response, MAX_RESPONSE)),
                    )
                    .await?;
                Ok(Disposition::Sent {
                    smtp_code: verdict.smtp_code,
                    response: verdict.response.clone(),
                })
            }
            WireKind::Refused => {
                sending
                    .mark_failed(
                        tenant,
                        claim,
                        Some(attribution),
                        &verdict.code,
                        &verdict.message,
                        verdict.smtp_code,
                        // The `deferred` event, when the receiver's reply was
                        // transient. Built here because this is where the wire
                        // verdict is, and written inside `mark_failed`'s
                        // transaction so the deferral and the `sent` event it
                        // is measured against are one commit.
                        Deferral::from_reply(
                            verdict.smtp_code,
                            verdict.classification.as_deref(),
                            verdict.enhanced.as_deref(),
                        )
                        .as_ref(),
                    )
                    .await?;
                Ok(Disposition::Failed {
                    code: verdict.code.clone(),
                    message: verdict.message.clone(),
                    smtp_code: verdict.smtp_code,
                    retryable: verdict.retryable,
                })
            }
            WireKind::Unknown => {
                sending
                    .mark_indeterminate(tenant, claim, attribution, &verdict.code, &verdict.message)
                    .await?;
                Ok(Disposition::Indeterminate {
                    code: verdict.code.clone(),
                    message: verdict.message.clone(),
                })
            }
        }
    }

    // ── the ceiling ─────────────────────────────────────────────────────────

    /// Hand one reserved mailbox-day slot back.
    ///
    /// The mirror of `send_repo::reserve_mailbox_day`, which spends a slot with
    /// `campaign_sent = campaign_sent + 1` inside the claim transaction. There
    /// is no repository function for the release because until this module
    /// existed nothing ever completed a send, so nothing ever had a slot to
    /// return; the statement is one column and one predicate and it lives with
    /// its only caller.
    ///
    /// `greatest(…, 0)` rather than a bare subtraction: a double release from a
    /// retried job must not drive the counter negative and hand a mailbox free
    /// sends.
    ///
    /// Returns whether a row was actually credited.
    async fn release_mailbox_day(
        &self,
        tenant: &Tenant,
        mailbox: MailboxId,
        local_day: NaiveDate,
    ) -> bool {
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            tracing::error!(
                mailbox = %mailbox,
                "could not acquire a connection to release a reserved send slot; this mailbox's \
                 daily ceiling is now one lower than it should be until the day rolls over"
            );
            return false;
        };
        let result = sqlx::query(
            "update mailbox_daily set campaign_sent = greatest(campaign_sent - 1, 0), \
                                      updated_at = $4 \
              where workspace_id = $1 and mailbox_id = $2 and local_day = $3 \
                and campaign_sent > 0",
        )
        .bind(tenant.workspace_id.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(local_day)
        .bind(self.now())
        .execute(&mut *conn)
        .await;

        match result {
            Ok(done) if done.rows_affected() == 1 => {
                metrics::counter!("outhey_send_ceiling_released_total").increment(1);
                true
            }
            Ok(_) => false,
            Err(error) => {
                tracing::error!(
                    %error,
                    mailbox = %mailbox,
                    "a reserved send slot could not be released; this mailbox's daily ceiling is \
                     now one lower than it should be until the day rolls over"
                );
                metrics::counter!("outhey_send_ceiling_release_failed_total").increment(1);
                false
            }
        }
    }

    // ── the in-band bounce ──────────────────────────────────────────────────

    /// Record every definite refusal this conversation carried, then apply the
    /// consequence each one earns.
    ///
    /// Returns operator-facing warnings; it never propagates. A bounce row that
    /// could not be written is a serious fault — the rate that drives the
    /// auto-pause is now short by one — but it is not a reason to lose the
    /// send's own outcome, which is already committed by the time this runs.
    ///
    /// # Order
    ///
    /// Record, then suppress, then link the two. [`bounce_repo::record`] mints
    /// the id, so there is nothing to reference until the row exists, and
    /// `bounce_repo::mark_suppressed` is deliberately a second write so that a
    /// suppression which failed leaves `suppressed = false` rather than a row
    /// claiming a consequence nobody applied.
    ///
    /// # Idempotence
    ///
    /// `Recorded::first_time` is the guard. A job that runs twice against the
    /// same attempt re-reads the same row and applies **no** consequence the
    /// second time: suppressing twice is harmless, but re-slotting a send that
    /// has already been re-slotted would hand the recipient a second copy.
    ///
    /// It is also the guard on the `bounced` event, and for a sharper reason:
    /// the consequences above are idempotent by nature, but a second event is a
    /// second bounce in the numerator of the rate that pauses campaigns. A job
    /// that ran twice would move a safety rail on evidence that does not exist.
    ///
    /// # Two facts, two rows
    ///
    /// Each refusal writes a `bounce` row **and** a `message_event` of kind
    /// `bounced`, in one transaction, because they are one fact recorded for two
    /// readers: `measure_rule_window` counts bounces from `bounce`, while the
    /// `fact_daily` rollup counts them from `message_event` and takes the class
    /// by joining back to the `bounce` row on `scheduled_send_id`. An event
    /// without its row would have no class; a row without its event is a bounce
    /// the rollup cannot see — which, until now, was every bounce this product
    /// has ever recorded in band.
    ///
    /// The event's attribution is the *same* [`SentAttribution`] the `sent`
    /// event was stamped with, so the numerator and the denominator land in the
    /// same group of `fact_daily`. Its `lead_id` is the one exception: it is
    /// carried only when the refused address is unambiguously this send's lead,
    /// exactly as the `bounce` row does it, because a `Cc` the campaign policy
    /// added is somebody else.
    #[allow(
        clippy::too_many_arguments,
        reason = "a bounce row denormalises the attribution of the send that caused it — claim, campaign, mailbox, attempt, recipient and reporting MTA are six independent columns and none is derivable from the others"
    )]
    async fn record_in_band(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &Delivery,
        assembled: &Assembled,
        attempt_id: uuid::Uuid,
        reporting_mta: &str,
        attribution: &SentAttribution,
        refusals: &[InBandRefusal],
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let occurred_at = self.now();

        // Collected rather than acted on inside the loop: suppression opens its
        // own transaction, and holding a connection across it would pin two.
        let mut suppress: Vec<(String, BounceId, Option<String>)> = Vec::new();
        let mut retry_delay = None;

        for refusal in refusals {
            let new = NewBounce {
                scheduled_send_id: claim.send_id,
                send_attempt_id: attempt_id,
                campaign_id: assembled.row.campaign_id,
                // Only when the refused address is unambiguously this send's
                // lead. A `Cc` or `Bcc` the campaign policy added is somebody
                // else, and attributing its bounce to the lead would put a
                // bounce on a person the receiver never mentioned.
                lead_id: refusal.attributed_lead(assembled.row.lead_id),
                mailbox_id: request.mailbox_id,
                recipient_email: &refusal.recipient,
                source: bounce_repo::SOURCE_SMTP_REPLY,
                // There is no DSN. RFC 3464 has nothing to say about a refusal
                // that never produced one, and writing `failed` here would
                // claim a report that does not exist.
                dsn_action: None,
                schema: refusal.schema,
                smtp_code: refusal.smtp_code,
                enhanced_code: refusal.enhanced_code.as_deref(),
                diagnostic_text: Some(&refusal.diagnostic_text),
                reporting_mta: Some(reporting_mta),
                correlation_method: bounce_repo::CORRELATION_IN_BAND,
                occurred_at,
            };

            // The event's lead is the bounce row's lead, and for the same
            // reason: only an address that is unambiguously this send's own.
            let mut who = *attribution;
            who.lead_id = new.lead_id;

            match self
                .write_bounce(tenant, &new, &who, claim.send_id, occurred_at)
                .await
            {
                Ok(recorded) => {
                    metrics::counter!(
                        "outhey_bounce_recorded_total",
                        "source" => bounce_repo::SOURCE_SMTP_REPLY,
                        "class" => refusal.schema.class,
                    )
                    .increment(1);
                    if !recorded.first_time {
                        continue;
                    }
                    if refusal.schema.suppresses_recipient {
                        suppress.push((
                            refusal.recipient.clone(),
                            recorded.id,
                            refusal.enhanced_code.clone(),
                        ));
                    }
                    if let Some(delay) = refusal.retry_delay_secs(claim.attempt_no) {
                        retry_delay = Some(delay);
                    }
                }
                Err(error) => {
                    tracing::error!(
                        %error,
                        send_id = %claim.send_id,
                        class = refusal.schema.class,
                        "the receiver refused this recipient in band and the bounce could not be \
                         written; the protection rules will not see it"
                    );
                    warnings.push(format!(
                        "the server refused this recipient and the bounce could not be \
                         recorded ({error}); no suppression was applied"
                    ));
                }
            }
        }

        for (address, bounce, enhanced) in suppress {
            warnings.extend(
                self.suppress_bounced_address(tenant, &address, bounce, enhanced.as_deref())
                    .await,
            );
        }

        if let (Some(delay), Some(campaign)) = (retry_delay, assembled.row.campaign_id) {
            self.defer_soft_bounce(tenant, claim, request, campaign, delay)
                .await;
        }

        warnings
    }

    /// Write one bounce and the event that describes it, or neither.
    ///
    /// The two rows are the same fact told to two readers.
    /// `analytics::measure_rule_window` counts bounces out of `bounce`, because
    /// that is where the class and `dsn_action` live; the `fact_daily` rollup
    /// counts them out of `message_event` and joins back to `bounce` on
    /// `scheduled_send_id` for the class. Written on two connections they could
    /// disagree, and the two numbers an operator is shown for one incident
    /// would stop matching — which is the failure this product's one-bounce-rate
    /// rule exists to prevent.
    ///
    /// The event carries no class of its own. The authoritative classification
    /// stays on the `bounce` row, and `meta.bounce_id` names the exact row this
    /// event was written for, so a number can be explained back to the refusal
    /// that produced it rather than to a same-second neighbour.
    ///
    /// It is written only when the row is new. `bounce_dedupe_uidx` makes the
    /// insert idempotent, but `message_event` is append-only and has no such
    /// guard: a job that ran twice would write a second `bounced` event, and a
    /// numerator that counts one refusal twice moves an auto-pause on evidence
    /// that does not exist.
    ///
    /// This runs *after* the send's own outcome is committed, so it is outside
    /// the delivery window and its failure cannot make a delivered message look
    /// retryable. The caller turns an error into an operator warning.
    async fn write_bounce(
        &self,
        tenant: &Tenant,
        new: &NewBounce<'_>,
        attribution: &SentAttribution,
        send_id: ScheduledSendId,
        occurred_at: DateTime<Utc>,
    ) -> Result<bounce_repo::Recorded, DbError> {
        let workspace = tenant.workspace_id;
        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let recorded = bounce_repo::record(&mut tx, workspace, new).await?;
        if recorded.first_time {
            message_event_repo::record(
                &mut tx,
                workspace,
                &attribution.event(
                    message_event_repo::SendEventKind::Bounced,
                    send_id,
                    occurred_at,
                ),
                serde_json::json!({ "bounce_id": recorded.id.to_string() }),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(recorded)
    }

    /// Suppress one address a hard bounce killed, and link the entry back to
    /// the bounce that caused it.
    ///
    /// Only reached from `schema.suppresses_recipient`, which is
    /// `tp_domain::smtp::classify`'s own judgement. **Address only.** A
    /// `HardDomain` verdict — the recipient's whole domain does not resolve —
    /// is stored as `hard` by `schema_class` precisely because suppressing an
    /// entire domain off one conversation has a blast radius that belongs to
    /// the path which can see more than one send.
    async fn suppress_bounced_address(
        &self,
        tenant: &Tenant,
        address: &str,
        bounce: BounceId,
        enhanced: Option<&str>,
    ) -> Vec<String> {
        let mut entry = NewEntry::address(address, "hard_bounce");
        entry.source = Some(match enhanced {
            Some(status) => format!("smtp_reply:{status}"),
            None => "smtp_reply".to_owned(),
        });
        entry.evidence_ref = Some(format!("bounce:{bounce}"));

        let row = match SuppressionService::new(self.ctx.clone())
            .add(&tenant.scope, tenant.workspace_id, &entry, None)
            .await
        {
            Ok(row) => row,
            Err(error) => {
                tracing::error!(
                    %error,
                    "a hard bounce was recorded and the address could not be suppressed; this \
                     campaign will send to a dead address again"
                );
                return vec![format!(
                    "the server said this address is permanently undeliverable, the bounce was \
                     recorded, and the suppression failed ({error}). The address is still \
                     contactable and should be suppressed by hand."
                )];
            }
        };

        metrics::counter!("outhey_bounce_suppressed_total").increment(1);
        tracing::warn!(
            %bounce,
            entry = %row.id,
            "a hard bounce was refused in band; the address is now suppressed"
        );

        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return Vec::new();
        };
        if let Err(error) =
            bounce_repo::mark_suppressed(&mut conn, tenant.workspace_id, bounce, row.id).await
        {
            // The suppression is applied and that is the consequence that
            // matters; the link is provenance and its loss is a reporting
            // defect, not a delivery one.
            tracing::warn!(%error, %bounce, "the bounce could not be linked to its suppression entry");
        }
        Vec::new()
    }

    /// Put a soft-bounced send back in the queue on the schedule
    /// [`soft_retry_delay_secs`] sets.
    ///
    /// # Why this is not `send_repo::defer`
    ///
    /// The row is `failed` by the time this runs — `commit_outcome` has already
    /// written the receiver's refusal — and `0111`'s transition table has no
    /// `sending → deferred` and no `failed → deferred` edge. It has exactly one
    /// edge for this situation, `failed → planned`, whose own note reads
    /// *"retryable failure below `max_attempts`, re-slotted"*. So the row is
    /// re-slotted, and `max_attempts` is in the predicate because the delay
    /// schedule and the row's own attempt budget are two separate ceilings and
    /// the send stops at whichever comes first.
    ///
    /// # Why the job is enqueued in the same transaction
    ///
    /// Nothing sweeps the `planned` set: a `send.email` job is enqueued
    /// alongside every row the planner places, and the queue is what actually
    /// runs a send. A re-slot without a job is a row that says "scheduled" and
    /// never moves; a job without a re-slot claims nothing. One commit, or
    /// neither. `send_job`'s dedupe key is `send.email:<send id>`, so a retry
    /// of *this* job cannot stack a second copy on the queue.
    ///
    /// The previous attempt's `failure`, `last_smtp_code` and
    /// `last_smtp_response` are deliberately left on the row: they are why it
    /// is waiting, and an operator looking at a send that is queued for four
    /// hours' time deserves the server's own words for it.
    async fn defer_soft_bounce(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &Delivery,
        campaign: CampaignId,
        delay: u64,
    ) {
        let Some(retry_at) = self.now().checked_add_signed(chrono::Duration::seconds(
            i64::try_from(delay).unwrap_or(i64::MAX),
        )) else {
            return;
        };

        let workspace = tenant.workspace_id;
        let send_id = claim.send_id;
        let token = claim.token;
        let mailbox = request.mailbox_id;

        let outcome = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                let reslotted = sqlx::query(
                    "update scheduled_send set \
                         status = 'planned', scheduled_for = $4, resolution_source = null, \
                         claim_token = null, claimed_by = null, claimed_at = null, \
                         lease_expires_at = null \
                      where workspace_id = $1 and id = $2 and claim_token = $3 \
                        and status = 'failed' and attempt_no < max_attempts",
                )
                .bind(workspace.as_uuid())
                .bind(send_id.as_uuid())
                .bind(token)
                .bind(retry_at)
                .execute(&mut *conn)
                .await?;
                if reslotted.rows_affected() != 1 {
                    return Ok(false);
                }
                enqueue(
                    &mut *conn,
                    &send_job(workspace, campaign, send_id, mailbox, retry_at),
                )
                .await?;
                Ok(true)
            })
        })
        .await;

        match outcome {
            Ok(true) => {
                metrics::counter!("outhey_send_soft_bounce_retry_total").increment(1);
                tracing::info!(
                    send_id = %claim.send_id,
                    %retry_at,
                    "the receiver refused this send temporarily; it is re-slotted for another \
                     attempt and the address is not suppressed"
                );
            }
            Ok(false) => {
                tracing::info!(
                    send_id = %claim.send_id,
                    attempt = claim.attempt_no,
                    "a soft in-band bounce earned a retry and the row did not take it — its \
                     attempt budget is spent, or another writer moved it"
                );
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    send_id = %claim.send_id,
                    "a soft in-band bounce could not be re-slotted; the send stays failed"
                );
            }
        }
    }

    // ── row writes that must never fail the caller ──────────────────────────

    /// Record a definite failure against the claim, logging rather than
    /// propagating: the caller is already reporting a failure and losing the
    /// reason to a second one helps nobody.
    ///
    /// # Why no attempt event
    ///
    /// Every caller of this helper is *before* the conversation — assembly, DKIM
    /// signing, connect, TLS, `AUTH` — and the row is still `claimed`. Nothing
    /// was offered to a receiver, so there is no transmission to count: `sent`
    /// is the attempt event, and an attempt that never reached a socket in the
    /// denominator would inflate it. An inflated denominator makes the bounce
    /// rate read **low**, which is the direction in which the auto-pause never
    /// fires — so `None` here is a deliberate refusal to count, not an
    /// omission. `commit_outcome` is the path that watched a conversation and
    /// it passes `Some`.
    ///
    /// # And no deferral either
    ///
    /// A `4xx` from a *connect*, `STARTTLS` or `AUTH` failure is a fact about
    /// this mailbox's own session, not about a transmission a receiver deferred
    /// — nothing had been offered yet. Recording it as `deferred` would put a
    /// numerator against a denominator that, correctly, never moved: the rate
    /// could then exceed 1, and `throttle_rate` would quarantine a mailbox for
    /// failing to log in. `None` here is the same deliberate refusal to count
    /// as the `None` above it.
    async fn write_failed(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        code: &str,
        message: &str,
        smtp_code: Option<i32>,
    ) {
        if let Err(error) = SendingService::new(self.ctx.clone())
            .mark_failed(tenant, claim, None, code, message, smtp_code, None)
            .await
        {
            tracing::error!(%error, send_id = %claim.send_id, "could not record a send failure");
        }
    }

    /// Put a still-`claimed` row back in the queue.
    async fn write_deferred(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        reason: send_repo::DeferReason,
    ) {
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return;
        };
        let when = self
            .now()
            .checked_add_signed(chrono::Duration::minutes(10))
            .unwrap_or_else(|| self.now());
        if let Err(error) =
            send_repo::defer(&mut conn, tenant.workspace_id, claim.send_id, reason, when).await
        {
            tracing::error!(%error, send_id = %claim.send_id, "could not defer a claimed send");
        }
    }

    /// Turn a connect, TLS or `AUTH` failure into a recorded outcome.
    ///
    /// The row is still `claimed`, so a retryable failure is **deferred** — put
    /// back in the queue with its attempt intact — and only a permanent one is
    /// marked failed. A wrong password is not worth six retries; a `421` is.
    #[allow(
        clippy::too_many_arguments,
        reason = "the failure, its transcript, the assembled message and the three flags the report carries are independent facts and none is derivable from the others"
    )]
    async fn record_connect_failure(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &Delivery,
        assembled: &Assembled,
        attempt_id: uuid::Uuid,
        transcript: &SmtpTranscript,
        error: &tp_mail::MailError,
        dkim_signed: bool,
        released: bool,
        mut warnings: Vec<String>,
    ) -> SendReport {
        let last = transcript.last_failure();
        let joined = last
            .map(|exchange| exchange.lines.join(" "))
            .unwrap_or_default();
        let enhanced = EnhancedStatus::find_in(&joined);
        let smtp_code = last.and_then(|exchange| exchange.code).map(i32::from);
        let retryable = last
            .and_then(|exchange| exchange.code)
            .is_some_and(|code| (400..500).contains(&code));

        let message = describe(&format!("{error}"), &joined, enhanced);
        let code = if matches!(error, tp_mail::MailError::Auth(_)) {
            "smtp_auth_rejected"
        } else {
            "smtp_connect_failed"
        };

        // Even a failure that never authenticated has evidence worth keeping,
        // and the attempt row it hangs off was written before the dial.
        let verdict = WireVerdict {
            kind: WireKind::Refused,
            stage: if matches!(error, tp_mail::MailError::Auth(_)) {
                "auth"
            } else {
                "connect"
            }
            .to_owned(),
            code: code.to_owned(),
            message: message.clone(),
            response: joined.clone(),
            summary: message.clone(),
            smtp_code,
            enhanced: enhanced.map(|status| status.to_string()),
            classification: None,
            retryable,
            // Nothing was ever offered: the body did not leave this process.
            definitely_not_delivered: true,
            transcript_looked_unredacted: transcript.looks_unredacted(),
        };
        let stored = self
            .store_transcript(
                tenant,
                request.mailbox_id,
                attempt_id,
                transcript,
                &verdict,
                0,
            )
            .await;
        if !stored {
            warnings.push("the SMTP transcript for this failure could not be stored".to_owned());
        }
        self.finish_attempt(tenant, attempt_id, &verdict, stored)
            .await;

        if retryable
            && (assembled.row.campaign_id.is_some()
                || claim.attempt_no < assembled.row.max_attempts)
        {
            self.write_deferred(tenant, claim, send_repo::DeferReason::MailboxUnavailable)
                .await;
        } else {
            self.write_failed(tenant, claim, code, &message, smtp_code)
                .await;
        }

        metrics::counter!("outhey_send_outcome_total", "disposition" => "not_attempted")
            .increment(1);

        SendReport {
            disposition: Disposition::NotAttempted {
                code: code.to_owned(),
                message,
            },
            message_id: Some(assembled.message_id.clone()),
            attempt_id: Some(attempt_id),
            ceiling_released: released,
            transcript_stored: stored,
            dkim_signed,
            warnings,
        }
    }

    // ── evidence rows ───────────────────────────────────────────────────────

    /// Write the `send_attempt` row before the body is offered.
    #[allow(
        clippy::too_many_arguments,
        reason = "send_attempt denormalises attribution on purpose so evidence outlives a deleted campaign; every argument is one of those columns"
    )]
    async fn insert_attempt(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        request: &Delivery,
        assembled: &Assembled,
        attempt_id: uuid::Uuid,
        dkim_signed: bool,
        dkim_selector: Option<&str>,
        body_bytes: usize,
        started_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let recipient = assembled.envelope_to.first().cloned().unwrap_or_default();
        let digest: [u8; 32] = Sha256::digest(recipient.to_ascii_lowercase().as_bytes()).into();
        sqlx::query(
            "insert into send_attempt \
                 (id, workspace_id, scheduled_send_id, attempt_no, claim_token, claim_epoch, \
                  mailbox_id, campaign_id, lead_id, variant_id, step_index, mime_message_id, \
                  envelope_from, envelope_to, envelope_to_sha256, transport, dkim_signed, \
                  dkim_selector, body_bytes, started_at) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
        )
        .bind(attempt_id)
        .bind(tenant.workspace_id.as_uuid())
        .bind(claim.send_id.as_uuid())
        .bind(claim.attempt_no.max(1))
        .bind(claim.token)
        .bind(claim.epoch)
        .bind(request.mailbox_id.as_uuid())
        .bind(assembled.row.campaign_id.map(|id| id.as_uuid()))
        .bind(assembled.row.lead_id.map(|id| id.as_uuid()))
        .bind(assembled.row.variant_id.map(|id| id.as_uuid()))
        .bind(assembled.row.step_index)
        .bind(&assembled.message_id)
        .bind(&assembled.envelope_from)
        .bind(&recipient)
        .bind(digest.to_vec())
        .bind(transport_kind(&assembled.credentials))
        .bind(dkim_signed)
        .bind(dkim_selector)
        .bind(i32::try_from(body_bytes).unwrap_or(i32::MAX))
        .bind(started_at)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Close an attempt out that never reached the wire.
    ///
    /// `aborted`, not `rejected`: no server refused anything. The distinction
    /// is what lets the failure view separate "the provider said no" from
    /// "we never got as far as asking".
    async fn abort_attempt(&self, tenant: &Tenant, attempt_id: uuid::Uuid, code: &str, why: &str) {
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return;
        };
        let result = sqlx::query(
            "update send_attempt set finished_at = $3, outcome = 'aborted', \
                                     definitely_not_delivered = true, error_kind = $4, \
                                     error_detail = $5 \
              where id = $1 and workspace_id = $2",
        )
        .bind(attempt_id)
        .bind(tenant.workspace_id.as_uuid())
        .bind(self.now())
        .bind(code)
        .bind(serde_json::json!({ "message": truncate(why, 2048) }))
        .execute(&mut *conn)
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, %attempt_id, "the aborted send_attempt could not be closed out");
        }
    }

    /// Close the `send_attempt` row out with what happened.
    async fn finish_attempt(
        &self,
        tenant: &Tenant,
        attempt_id: uuid::Uuid,
        verdict: &WireVerdict,
        transcript_stored: bool,
    ) {
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return;
        };
        let result = sqlx::query(
            "update send_attempt set finished_at = $3, outcome = $4, \
                                     definitely_not_delivered = $5, failure_stage = $6, \
                                     smtp_code = $7, smtp_enhanced = $8, smtp_response = $9, \
                                     error_kind = $10, error_detail = $11, \
                                     transcript_id = case when $12 then $1 else transcript_id end \
              where id = $1 and workspace_id = $2",
        )
        .bind(attempt_id)
        .bind(tenant.workspace_id.as_uuid())
        .bind(self.now())
        .bind(verdict.kind.outcome())
        .bind(verdict.definitely_not_delivered)
        .bind(verdict.failure_stage())
        .bind(verdict.smtp_code)
        .bind(verdict.enhanced.as_deref())
        .bind(truncate(&verdict.response, 2048))
        .bind((!verdict.kind.is_accepted()).then(|| verdict.code.clone()))
        .bind(serde_json::json!({
            "message": verdict.message,
            "classification": verdict.classification,
            "retryable": verdict.retryable,
            "stage": verdict.stage,
            "enhanced_meaning": verdict
                .enhanced
                .as_deref()
                .and_then(|text| text.parse::<EnhancedStatus>().ok())
                .and_then(EnhancedStatus::meaning),
        }))
        .bind(transcript_stored)
        .execute(&mut *conn)
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, %attempt_id, "the send_attempt outcome could not be written");
        }
    }

    /// Store the verbatim conversation.
    ///
    /// **Withheld, never scrubbed at display time**, if the redaction check
    /// says it might carry credential material: direct SQL access to this table
    /// is a feature of the product, so a credential must not reach the column
    /// in the first place.
    ///
    /// `capture_class` is `failure` for anything that did not succeed — those
    /// rows have no `retain_until` and are kept forever, because they are the
    /// diagnostic corpus and they are small.
    async fn store_transcript(
        &self,
        tenant: &Tenant,
        mailbox: MailboxId,
        attempt_id: uuid::Uuid,
        transcript: &SmtpTranscript,
        verdict: &WireVerdict,
        body_bytes: usize,
    ) -> bool {
        if transcript.looks_unredacted() {
            tracing::error!(
                %attempt_id,
                "an SMTP transcript failed its own redaction check and was not stored"
            );
            metrics::counter!("outhey_transcript_withheld_total").increment(1);
            return false;
        }
        let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {
            return false;
        };
        let exchanges = serde_json::to_value(&transcript.exchanges).unwrap_or_else(
            |_| serde_json::json!([{ "error": "the exchange list would not serialise" }]),
        );
        let tls = transcript
            .tls
            .as_ref()
            .and_then(|info| serde_json::to_value(info).ok());
        let capture_class = if verdict.kind.is_accepted() {
            "sample"
        } else {
            "failure"
        };
        let final_lines: Vec<String> = transcript.last_failure().map_or_else(
            || vec![verdict.response.clone()],
            |exchange| exchange.lines.clone(),
        );

        let result = sqlx::query(
            "insert into smtp_transcript \
                 (id, workspace_id, send_attempt_id, mailbox_id, started_at, finished_at, \
                  remote_host, tls, esmtp_capabilities, exchanges, final_code, final_enhanced, \
                  final_lines, body_bytes, capture_class, truncated, truncation_reason) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        )
        .bind(attempt_id)
        .bind(tenant.workspace_id.as_uuid())
        .bind(attempt_id)
        .bind(mailbox.as_uuid())
        .bind(transcript.started_at)
        .bind(transcript.finished_at)
        .bind(&transcript.host)
        .bind(tls)
        .bind(&transcript.esmtp_capabilities)
        .bind(exchanges)
        .bind(verdict.smtp_code)
        .bind(verdict.enhanced.as_deref())
        .bind(&final_lines)
        .bind(i32::try_from(body_bytes).unwrap_or(i32::MAX))
        .bind(capture_class)
        .bind(transcript.truncated)
        .bind(transcript.truncated.then_some("exchange_count"))
        .execute(&mut *conn)
        .await;

        match result {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(%error, %attempt_id, "the SMTP transcript could not be stored");
                false
            }
        }
    }

    // ── configuration ───────────────────────────────────────────────────────

    /// A transport over the guarded egress layer. Every dial goes through it.
    pub(crate) async fn transport(&self) -> Result<SmtpTransport, SendError> {
        let guard = egress_guard(self.ctx.config())
            .map_err(|error| SendError::Configuration(error.to_string()))?;
        let tls = mail_tls(self.ctx.config())
            .await
            .map_err(|error| SendError::Configuration(error.to_string()))?;
        Ok(SmtpTransport::new(guard, tls, Arc::clone(self.ctx.clock())))
    }

    /// Open this mailbox's SMTP credential.
    ///
    /// An OAuth access token wins when one is stored: a mailbox connected
    /// through the consent flow has no password, and trying one would produce a
    /// real authentication failure against a credential the operator never set.
    pub(crate) async fn open_credentials(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox: &mailbox_repo::MailboxRow,
    ) -> Option<SmtpCredentials> {
        crate::services::mailbox_oauth::MailboxOAuthService::new(self.ctx.clone())
            .ensure_fresh(conn, mailbox)
            .await
            .ok()?;
        let opener: Arc<dyn SecretOpener> = match self.ctx.keyring() {
            Some(keyring) => Arc::new(KeyringOpener::new(Arc::clone(keyring))),
            None => Arc::new(UnavailableOpener),
        };
        let username = mailbox
            .smtp_username
            .clone()
            .unwrap_or_else(|| mailbox.email.clone());

        for purpose in [
            CredentialPurpose::OauthAccessToken,
            CredentialPurpose::SmtpPassword,
            CredentialPurpose::AppPassword,
        ] {
            let found = mailbox_repo::active_credential(conn, workspace, mailbox.id, purpose)
                .await
                .ok()
                .flatten();
            let Some((id, sealed)) = found else {
                continue;
            };
            let Ok(secret) = opener.open(workspace, id, &sealed) else {
                continue;
            };
            return Some(if purpose == CredentialPurpose::OauthAccessToken {
                auth::xoauth2(username, secret.expose_secret().to_owned())
            } else {
                auth::password(username, secret.expose_secret().to_owned())
            });
        }
        None
    }

    /// Load the sending domain's active DKIM key.
    ///
    /// `None` — not an error — when the mailbox has no managed domain or the
    /// domain has no active key. The caller warns loudly and sends unsigned
    /// rather than silently claiming a signature it did not make.
    async fn load_signing_keys(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox: &mailbox_repo::MailboxRow,
    ) -> Option<Signing> {
        let domain_id = mailbox.domain_id?;
        let domain = domain_repo::find(conn, workspace, domain_id).await.ok()??;
        let (key_id, selector, sealed) = domain_repo::load_signing_key(conn, workspace, domain_id)
            .await
            .ok()??;

        let keyring = self.ctx.keyring()?;
        let aad = tp_db::crypto::envelope::Aad::for_row(
            workspace.as_uuid(),
            "domain_dkim_key",
            "private_key",
            key_id.as_uuid(),
        );
        let envelope = tp_db::crypto::envelope::Envelope::from_columns(
            sealed.ciphertext.clone(),
            &sealed.nonce,
            &sealed.key_id,
            Some(&sealed.alg),
        )
        .ok()?;
        let plaintext = envelope
            .open(keyring, tp_db::crypto::dek::DKIM_PRIVATE_KEY, &aad)
            .ok()?;
        let der = plaintext.to_vec();

        // The generator emits RSA in PKCS#1 and Ed25519 in PKCS#8. An imported
        // key may be PKCS#8 RSA, so that is tried second rather than assumed.
        let key = SigningKey::rsa_pkcs1(&domain.domain, &selector, &der)
            .or_else(|_| SigningKey::rsa_pkcs8(&domain.domain, &selector, &der))
            .or_else(|_| SigningKey::ed25519(&domain.domain, &selector, &der))
            .ok()?;

        Some(Signing {
            selector,
            keys: vec![key],
        })
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Assembly products
// ═════════════════════════════════════════════════════════════════════════════

/// Everything the transmission phase needs, assembled and validated.
struct Assembled {
    row: send_repo::ScheduledSendRow,
    /// The lead's address — envelope recipient number one, before any `Cc` or
    /// `Bcc`. Kept out of `envelope_to` order dependence on purpose: an in-band
    /// bounce is a fact about *this* address, and picking it back out of a
    /// positional vector is how it would one day become the operator's own
    /// archive `Bcc`.
    recipient: String,
    message_id: String,
    raw: Vec<u8>,
    envelope: Envelope,
    envelope_from: String,
    envelope_to: Vec<String>,
    endpoint: SmtpEndpoint,
    credentials: SmtpCredentials,
    signing: Option<Signing>,
    warnings: Vec<String>,
}

struct Delivery {
    mailbox_id: MailboxId,
}

impl std::fmt::Debug for Assembled {
    /// Never prints the credential or the body.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assembled")
            .field("message_id", &self.message_id)
            .field("body_bytes", &self.raw.len())
            .field("host", &self.endpoint.host)
            .finish_non_exhaustive()
    }
}

/// The signing material for one sending domain.
struct Signing {
    selector: String,
    keys: Vec<SigningKey>,
}

/// The copy of one variant, as stored.
#[derive(Debug, Clone, sqlx::FromRow)]
struct VariantCopy {
    subject: Option<String>,
    body_html: Option<String>,
    body_text: Option<String>,
}

/// Read one variant's copy, workspace-scoped.
async fn variant_content(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    variant: tp_domain::ids::SequenceVariantId,
) -> Result<Option<VariantCopy>, DbError> {
    sqlx::query_as::<_, VariantCopy>(
        "select subject, body_html, body_text from sequence_variant \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(variant.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The threading chain for a follow-up: the ids this campaign has already put
/// on the wire to this lead, oldest first.
///
/// RFC 5322 §3.6.4 and the rule that gets it wrong most often — `References` is
/// the whole ancestry, and `In-Reply-To` is the immediate parent. A follow-up
/// that carries only the parent's id loses the thread in Outlook by step three.
async fn thread_chain(
    pool: &sqlx::PgPool,
    tenant: &Tenant,
    campaign: CampaignId,
    lead: tp_domain::ids::LeadId,
) -> (Option<String>, Vec<String>) {
    let Ok(mut conn) = tenant.scope.acquire(pool).await else {
        return (None, Vec::new());
    };
    let rows = sqlx::query_scalar::<_, String>(
        "select mime_message_id from send_attempt \
          where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
            and outcome = 'accepted' \
          order by started_at",
    )
    .bind(tenant.workspace_id.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();

    let parent = rows.last().cloned();
    (parent, tp_mail::mime::trim_references(rows))
}

// ═════════════════════════════════════════════════════════════════════════════
// Merge-tag values
// ═════════════════════════════════════════════════════════════════════════════

/// How one built-in reads off a lead row.
///
/// The second argument is the address the envelope will actually carry, which
/// is `lead.email` normally and `lead.email_normalized` when only the
/// normalised form survived. `{{email}}` renders *that* string and not the
/// column, because a body that names a different address than `To:` is its own
/// bug.
type BuiltinReader = fn(&lead_repo::LeadRow, &str) -> Option<String>;

/// Every name in [`sequence::BUILTINS`], paired with the value it reads.
///
/// # This table and that one must agree, and a test says so
///
/// [`sequence::BUILTINS`] is the catalogue three other things are already
/// written against: `capture_variables` accepts a tag **iff** its name is in
/// that table or is a live custom field, `value_expression` compiles a name to
/// the SQL that reads it, and `coverage` counts the audience with that SQL. A
/// name the catalogue accepts but this table cannot fill is a tag the editor
/// approves, the pre-flight report calls covered, and the renderer then refuses
/// — the send blocked at 3 a.m. for a token the product told the author was
/// fine. `builtin_readers_cover_the_catalogue` fails the build if the two
/// tables drift apart.
///
/// Five names were missing before this table existed — `seniority`,
/// `department`, `linkedin`, `location` and `personalization`, the last three of
/// which design-api.md §4.10.11 names explicitly — and `linkedin_url` was
/// published under a name the catalogue does not have, so a workspace with a
/// `linkedin_url` custom field had it shadowed by a column the coverage report
/// never read. That is the drift this pairing closes.
const BUILTIN_READERS: &[(&str, BuiltinReader)] = &[
    ("email", |_lead, email| Some(email.to_owned())),
    ("first_name", |lead, _email| lead.first_name.clone()),
    ("last_name", |lead, _email| lead.last_name.clone()),
    ("full_name", |lead, _email| lead.full_name.clone()),
    ("company_name", |lead, _email| lead.company_name.clone()),
    ("company_domain", |lead, _email| lead.company_domain.clone()),
    ("website", |lead, _email| lead.website.clone()),
    ("phone", |lead, _email| lead.phone.clone()),
    ("title", |lead, _email| lead.title.clone()),
    ("seniority", |lead, _email| lead.seniority.clone()),
    ("department", |lead, _email| lead.department.clone()),
    ("industry", |lead, _email| lead.industry.clone()),
    ("city", |lead, _email| lead.city.clone()),
    ("state", |lead, _email| lead.state.clone()),
    ("country", |lead, _email| lead.country.clone()),
    ("linkedin", |lead, _email| lead.linkedin_url.clone()),
    // `coalesce(nullif(btrim(city), ''), nullif(btrim(state), ''), …)` in Rust:
    // the first part the lead actually has, which is the honest reading of
    // "does this lead have a location".
    ("location", |lead, _email| {
        [&lead.city, &lead.state, &lead.country]
            .into_iter()
            .flatten()
            .map(|part| part.trim())
            .find(|part| !part.is_empty())
            .map(str::to_owned)
    }),
    // A built-in whose *source* is the custom document: the enrichment slot has
    // no column of its own, and the catalogue records it as `l.custom->>
    // 'personalization'`. Reading it here rather than letting the custom layer
    // supply it keeps one rule — a catalogue name is served by this table —
    // instead of two.
    ("personalization", |lead, _email| {
        custom_value(&lead.custom, "personalization")
    }),
];

/// One value out of a lead's `custom` document, rendered the way Postgres's
/// `->>` renders it.
///
/// Matching that operator is not tidiness. `custom_field::uncastable_sample`,
/// `segment::resolve_field` and `sequence::count_coverage` all read a custom
/// value as `custom ->> key`, and the last of those is what tells the operator
/// "94 of 100 leads have `company_size`" before they launch. If this function
/// disagreed with `->>` about what counts as a value, that number would be a
/// promise the send does not keep.
///
/// So: JSON `null` is absent, a JSON string is its own text with no quotes, and
/// every other type is its JSON form — `42`, `true`, `["a","b"]` — exactly as
/// `->>` returns it. Postgres puts a space after `:` and `,` when it prints a
/// nested object and `serde_json` does not; the two therefore differ in
/// whitespace for an object-valued custom field and agree on the only thing
/// coverage asks, which is whether the value is empty.
fn custom_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// One named key out of a lead's `custom` document. `None` when the document is
/// not an object, has no such key, or holds `null` there.
fn custom_value(custom: &serde_json::Value, key: &str) -> Option<String> {
    custom.get(key).and_then(custom_text)
}

/// Is this value one a merge tag may resolve to?
///
/// The same filter the rest of the pipeline uses: `resolve` treats a
/// whitespace-only value as unresolved so `{{title|friend}}` gives "friend"
/// rather than "Dear  ,", and `count_coverage` counts `btrim(…) <> ''`. A blank
/// stored here would make the two disagree.
fn renderable(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

/// The merge-tag values one lead has: the built-in catalogue, and the lead's
/// custom document.
///
/// # Precedence: a catalogue name always means the catalogue
///
/// A custom field key and a built-in name can collide, and not only in theory.
/// `custom_field_key_shape_chk` is `^[a-z][a-z0-9_]{0,63}$` with no reserved
/// list, and `lead_import::suggest_mapping` hands a *second* column claiming an
/// already-taken field to `custom_fields.<slug>` — so a CSV with two "Title"
/// columns produces a `title` custom field sitting next to the `title` column,
/// and the same goes for city, state, country, phone, website, industry,
/// seniority and department. So the two layers are applied in a fixed order and
/// the collision is decided here rather than by whichever key a map happened to
/// yield first:
///
/// **If a name is in [`sequence::BUILTINS`], the custom document is never
/// consulted for it — not even when the built-in is empty for this lead.**
///
/// The rejected alternative was value-level: take the column when it has a
/// value, fall back to `custom` when it does not. It reads as the friendlier
/// rule and it is the wrong one, because `capture_variables` already resolves a
/// colliding name to `source = "builtin"` and `coverage` already counts it with
/// `l.company_name`. Under the friendlier rule the pre-flight report would say
/// "3 of 100 leads have `company_name`" while the renderer quietly filled the
/// other 97 from somewhere the report never looked, and the same tag would
/// resolve from a different source lead by lead — the kind of difference nobody
/// finds until a prospect is addressed by a stale value. One name, one source,
/// everywhere.
///
/// Dropping the custom key rather than merely letting the built-in overwrite it
/// is therefore load-bearing: an empty column inserts nothing, and without the
/// exclusion a custom `first_name` would become *the* `first_name` for exactly
/// the leads whose column is blank.
///
/// # An unknown token blocks the send. On purpose.
///
/// A tag whose name this context cannot fill and whose author wrote no fallback
/// makes [`render_body`] return an error, which becomes
/// [`SendError::MissingVariable`], `Disposition::NotAttempted`, a `failed` row
/// carrying the reason and a
/// `outhey_send_not_attempted_total{code="send_blocked_missing_variable"}`
/// tick. The mailbox's spent slot is given back. Nothing reaches a socket.
///
/// The three candidates were: render blank, render the literal `{{token}}`, or
/// block.
///
/// *Render blank* is the failure that costs the most and shows the least. "Hi ,
/// quick question about " is instantly legible to the prospect as automation, it
/// is the single clearest spam signal a cold email can carry, and the operator
/// learns nothing — the send is recorded as delivered, the campaign's numbers
/// look healthy, and the reply rate quietly drops. It fails silently in the one
/// direction that cannot be undone: the mail is already at the far end.
///
/// *Render the literal* is worse still. It sends `Hi {{first_name}}` to a real
/// prospect, which is the same reputational damage plus visible evidence of a
/// broken tool.
///
/// *Block* costs one send, in a system where sends are cheap and scheduled. The
/// row is `failed` with the message naming the lead and the variable, the metric
/// carries a code, and the campaign keeps running for every other lead — this is
/// one send held, not a campaign halted. An operator who wanted the email out
/// with a hole in it can express that in one keystroke by writing the fallback
/// the syntax already has: `{{company_size|your team}}`. There is no keystroke
/// that un-sends "Hi ,".
///
/// That asymmetry is the whole argument. Blocking is recoverable and loud;
/// sending a hole is unrecoverable and quiet. It is also what design-api.md
/// §4.10.11 and SPEC.md §17 already specify ("there is no path to sending an
/// empty merge") and what `mergetag`'s rule 4 implements.
///
/// The block itself lands at send time, but it is no longer the *first* time
/// the operator hears about it. Three checks sit in front of it, and they answer
/// three different questions: `capture_variables` refuses an unknown *name* at
/// save time; `SequenceService::coverage` counts, per variable, how much of the
/// audience has a value; and pre-flight's `render_check` renders this exact
/// context for a bounded sample of the real audience and reports how many leads
/// would fail — `evaluate_clearance` in `services/campaign.rs` calls
/// `mergetag::audience_report` for it, over contexts this function builds. Only
/// the third is per-lead, and only the third sees a chained fallback resolve.
/// What survives all three and fails here is a lead whose value went away after
/// the clearance was taken.
///
/// The narrow case this rule deliberately does **not** soften: a custom field
/// deleted after the copy was saved. `capture_variables` validated the name at
/// save time, so a token that fails here is one whose field went away
/// underneath a live campaign. Blocking is right for that too — the alternative
/// is mailing the hole the deletion opened.
///
/// # These values are untrusted
///
/// Everything here came from a CSV, an API body or an enrichment provider.
/// `render_subject` strips CR, LF and NUL before a value can reach a header
/// slot, and `render_body` never re-scans a substituted value for template or
/// spintax syntax, so a company name of `{{secret}}` renders as that text.
/// Wiring `lead.custom` in widens the set of strings that reach those paths; it
/// does not widen what they permit.
///
/// `pub(crate)` and not private: pre-flight's `render_check` must build the
/// **same** context the executor will, or it would clear a campaign against a
/// different set of variables than the one that gets sent. One builder, two
/// callers, and the precedence rule above is stated once.
pub(crate) fn render_context<'a>(lead: &lead_repo::LeadRow, email: &'a str) -> RenderContext<'a> {
    let mut context = RenderContext::new(email);

    // Layer 1 — the lead's custom document, minus every name the catalogue
    // owns. Keys are stored exactly as `->>` would address them; `lookup` is
    // case-insensitive already, so the exclusion test is the only place that
    // has to fold case.
    if let serde_json::Value::Object(custom) = &lead.custom {
        for (key, value) in custom {
            if sequence::builtin(&key.to_ascii_lowercase()).is_some() {
                continue;
            }
            if let Some(text) = custom_text(value).and_then(renderable) {
                context.variables.insert(key.clone(), text);
            }
        }
    }

    // Layer 2 — the catalogue.
    for (key, read) in BUILTIN_READERS {
        if let Some(value) = read(lead, email).and_then(renderable) {
            context.variables.insert((*key).to_owned(), value);
        }
    }

    context
}

/// A stable 64-bit seed from a send id, so spintax is reproducible.
fn seed_from(id: uuid::Uuid) -> u64 {
    let mut head = [0_u8; 8];
    for (slot, byte) in head.iter_mut().zip(id.as_bytes().iter()) {
        *slot = *byte;
    }
    u64::from_be_bytes(head)
}

/// The submission endpoint for one mailbox.
pub(crate) fn smtp_endpoint(mailbox: &mailbox_repo::MailboxRow) -> Result<SmtpEndpoint, SendError> {
    let host = mailbox.smtp_host.clone().unwrap_or_default();
    if host.is_empty() {
        return Err(SendError::Configuration(
            "no SMTP host is configured for this mailbox, so nothing was dialled".to_owned(),
        ));
    }
    let security = match mailbox.smtp_security.as_deref() {
        Some("tls") => Security::ImplicitTls,
        Some("none") if mailbox.allow_insecure_transport => Security::Plaintext,
        Some("none") => {
            return Err(SendError::Configuration(
                "this mailbox is configured for plaintext SMTP without the insecure-transport \
                 opt-in, so no credential was put on the wire"
                    .to_owned(),
            ));
        }
        // `StartTls` and never the opportunistic form: the host came from a
        // user, and a downgrade they cannot see is one an attacker can arrange.
        _ => Security::StartTls,
    };
    Ok(SmtpEndpoint {
        host,
        port: u16::try_from(mailbox.smtp_port.unwrap_or(587)).unwrap_or(587),
        security,
        ehlo_name: None,
        timeout: CONVERSATION_TIMEOUT,
    })
}

/// Build the SMTP envelope, refusing an address `lettre` will not parse.
pub(crate) fn build_envelope(from: &str, to: &[String]) -> Result<Envelope, String> {
    let sender = from
        .parse()
        .map_err(|_| format!("the envelope sender `{from}` is not a valid address"))?;
    let mut recipients = Vec::with_capacity(to.len());
    for address in to {
        recipients.push(
            address
                .parse()
                .map_err(|_| format!("the recipient `{address}` is not a valid address"))?,
        );
    }
    Envelope::new(Some(sender), recipients)
        .map_err(|error| format!("the envelope is not valid: {error}"))
}

/// What `send_attempt.transport` records.
fn transport_kind(credentials: &SmtpCredentials) -> &'static str {
    match credentials {
        SmtpCredentials::XOAuth2 { .. } => "oauth_smtp",
        _ => "smtp",
    }
}

/// One sentence that carries the enhanced status **with its registry meaning**.
///
/// "Authentication failed" is what the competition returns and it helps nobody
/// decide whether to fix a password, enable SMTP AUTH on the tenant, or wait
/// out a rate limit. RFC 3463's registry has the answer and it is free.
fn describe(error: &str, server_text: &str, enhanced: Option<EnhancedStatus>) -> String {
    let mut out = String::from(error);
    if !server_text.trim().is_empty() {
        out.push_str(" — the server said: ");
        out.push_str(server_text.trim());
    }
    if let Some(status) = enhanced {
        out.push_str(" [");
        out.push_str(&status.to_string());
        if let Some(meaning) = status.meaning() {
            out.push_str(": ");
            out.push_str(meaning);
        }
        out.push(']');
    }
    truncate(&out, 1_800)
}

/// Cut to a character boundary at or below `limit`.
fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let end = (0..=limit)
        .rev()
        .find(|index| text.is_char_boundary(*index))
        .unwrap_or(0);
    let mut out = text.get(..end).unwrap_or_default().to_owned();
    out.push('…');
    out
}

// ═════════════════════════════════════════════════════════════════════════════
// Classifying what happened on the wire
// ═════════════════════════════════════════════════════════════════════════════

/// The raw result of the conversation.
enum Wire {
    /// `SmtpConnection::send` returned.
    Completed(tp_mail::Result<tp_mail::smtp::SendOutcome>),
    /// The whole conversation exceeded its budget.
    TimedOut,
}

/// Which of the three outcome writes applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireKind {
    /// A `2xx` after the terminating dot.
    Accepted,
    /// Definitely not delivered.
    Refused,
    /// Nobody knows.
    Unknown,
}

impl WireKind {
    /// The `send_attempt.outcome` value.
    const fn outcome(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "rejected",
            Self::Unknown => "indeterminate",
        }
    }

    const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Everything the outcome writes and the evidence rows need.
#[derive(Debug, Clone)]
struct WireVerdict {
    kind: WireKind,
    stage: String,
    code: String,
    message: String,
    response: String,
    summary: String,
    smtp_code: Option<i32>,
    enhanced: Option<String>,
    classification: Option<String>,
    retryable: bool,
    definitely_not_delivered: bool,
    transcript_looked_unredacted: bool,
}

impl WireVerdict {
    /// The `send_attempt.failure_stage` value.
    ///
    /// `post_dot` rather than `data` once the body has been offered: the schema
    /// forbids `definitely_not_delivered` on a `post_dot` failure precisely
    /// because a failure there is the one that cannot be called.
    fn failure_stage(&self) -> Option<&str> {
        (self.kind != WireKind::Accepted).then_some(self.stage.as_str())
    }
}

/// Decide which of the three writes the conversation earned.
///
/// **This function is the whole safety argument of the module**, so its rules
/// are written out rather than inferred:
///
/// 1. `accepted` is only ever set by `SmtpConnection::send` after a `2xx`
///    reply to the terminating dot. Nothing else can produce it.
/// 2. A failure at `MAIL FROM`, `RCPT TO` or the `DATA` command is definite:
///    the body was never offered, so the recipient cannot have it.
/// 3. A failure *after* the body, **with a reply code**, is definite: the
///    server read the message and said no.
/// 4. A failure after the body **without** a reply code — a timeout, a dropped
///    socket, a TLS error — is [`WireKind::Unknown`]. The message may be in a
///    queue at the far end. This is the case `mark_indeterminate` exists for
///    and it is never collapsed into failure.
#[allow(
    clippy::too_many_lines,
    reason = "the four branches are one decision table and the table is the safety argument; splitting it would let a reader believe there are only three cases"
)]
fn classify_wire(wire: &Wire, transcript: &SmtpTranscript) -> WireVerdict {
    let unredacted = transcript.looks_unredacted();
    match wire {
        Wire::Completed(Ok(outcome)) if outcome.accepted => {
            let response = outcome.message.clone();
            WireVerdict {
                kind: WireKind::Accepted,
                stage: "data".to_owned(),
                code: "accepted".to_owned(),
                message: response.clone(),
                summary: format!("accepted with {}", outcome.code.unwrap_or(250)),
                response,
                smtp_code: outcome.code.map(i32::from),
                enhanced: outcome.enhanced.map(|status| status.to_string()),
                classification: None,
                retryable: false,
                definitely_not_delivered: false,
                transcript_looked_unredacted: unredacted,
            }
        }
        Wire::Completed(Ok(outcome)) => {
            // A refusal the server spelled out. Which stage decides whether it
            // is definite; whether there is a code decides it after the dot.
            let post_dot = outcome.stage == Stage::Data && outcome.code.is_none();
            let kind = if post_dot {
                WireKind::Unknown
            } else {
                WireKind::Refused
            };
            let verdict = outcome.verdict.clone();
            let enhanced = outcome.enhanced;
            let message = if post_dot {
                format!(
                    "the message body and the terminating dot were written, and the server \
                     never answered. The message may have been queued for delivery: this send \
                     is recorded as indeterminate rather than retried, because a retry would \
                     put a second copy in the recipient's inbox. Last state: {}",
                    describe(
                        "no reply after the terminating dot",
                        &outcome.message,
                        enhanced
                    )
                )
            } else {
                describe(
                    &format!(
                        "the server refused the message at {}",
                        stage_word(outcome.stage)
                    ),
                    &outcome.message,
                    enhanced,
                )
            };
            WireVerdict {
                kind,
                stage: if post_dot {
                    "post_dot".to_owned()
                } else {
                    stage_word(outcome.stage).to_owned()
                },
                code: refusal_code(outcome.stage, verdict.as_ref()),
                message,
                response: outcome.message.clone(),
                summary: format!(
                    "refused at {} with {:?}",
                    stage_word(outcome.stage),
                    outcome.code
                ),
                smtp_code: outcome.code.map(i32::from),
                enhanced: enhanced.map(|status| status.to_string()),
                classification: verdict
                    .as_ref()
                    .map(|verdict| verdict.classification.code().to_owned()),
                retryable: verdict
                    .as_ref()
                    .is_some_and(|verdict| verdict.classification.is_retryable()),
                definitely_not_delivered: !post_dot,
                transcript_looked_unredacted: unredacted,
            }
        }
        Wire::Completed(Err(error)) => {
            // The transport itself refused before writing anything — an 8-bit
            // body against a 7-bit server, an envelope needing SMTPUTF8. The
            // body never went out.
            WireVerdict {
                kind: WireKind::Refused,
                stage: "mail_from".to_owned(),
                code: "smtp_send_refused".to_owned(),
                message: describe(&error.to_string(), "", None),
                response: String::new(),
                summary: "refused before the body was offered".to_owned(),
                smtp_code: None,
                enhanced: None,
                classification: Some("protocol".to_owned()),
                retryable: false,
                definitely_not_delivered: true,
                transcript_looked_unredacted: unredacted,
            }
        }
        Wire::TimedOut => {
            // The budget expired somewhere in the conversation. Whether the dot
            // was written is exactly what we do not know, so the honest answer
            // is the transcript's last stage — and if the body was already on
            // its way, that is indeterminate.
            let offered = transcript
                .exchanges
                .iter()
                .any(|exchange| exchange.stage == "data");
            let kind = if offered {
                WireKind::Unknown
            } else {
                WireKind::Refused
            };
            WireVerdict {
                kind,
                stage: if offered { "post_dot" } else { "connect" }.to_owned(),
                code: if offered {
                    "smtp_timeout_after_data".to_owned()
                } else {
                    "smtp_timeout".to_owned()
                },
                message: if offered {
                    format!(
                        "the conversation exceeded its {}s budget after DATA had begun. \
                         Whether the server accepted the message is unknown, so this send is \
                         neither reported as sent nor retried.",
                        CONVERSATION_TIMEOUT.as_secs()
                    )
                } else {
                    format!(
                        "the conversation exceeded its {}s budget before the message body was \
                         offered, so nothing was delivered.",
                        CONVERSATION_TIMEOUT.as_secs()
                    )
                },
                response: String::new(),
                summary: "timed out".to_owned(),
                smtp_code: None,
                enhanced: None,
                classification: Some("soft".to_owned()),
                retryable: !offered,
                definitely_not_delivered: !offered,
                transcript_looked_unredacted: unredacted,
            }
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The bounces the conversation itself reported
// ═════════════════════════════════════════════════════════════════════════════

/// One recipient the sending conversation refused, with the judgement already
/// made and nothing left for the caller to guess.
///
/// Every field is derived from what the receiver actually said. There is no
/// default class, no "probably hard", and no entry at all for an outcome
/// `tp_db::repo::bounce::schema_class` declines to call a bounce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InBandRefusal {
    /// The address the receiver refused, as we sent it.
    pub recipient: String,
    /// Whether this address is the send's own lead, rather than a `Cc` or
    /// `Bcc` the campaign policy added. Only the lead's bounce is attributed to
    /// a lead, and only the lead's soft bounce re-slots the send.
    pub is_lead: bool,
    /// The verdict, translated into the `bounce` column vocabulary.
    pub schema: SchemaClass,
    /// The reply code the receiver gave. Always present: a refusal without one
    /// is not a definite refusal and never reaches this struct.
    pub smtp_code: Option<i32>,
    /// The RFC 3463 enhanced status, when the receiver sent one.
    pub enhanced_code: Option<String>,
    /// The receiver's own words, followed by the enhanced code's registry
    /// meaning so an operator does not have to look `5.1.1` up.
    pub diagnostic_text: String,
}

impl InBandRefusal {
    fn attributed_lead(&self, lead_id: Option<LeadId>) -> Option<LeadId> {
        lead_id.filter(|_| self.is_lead)
    }

    /// Delay after a refused attempt. The database also checks the send's attempt limit.
    #[must_use]
    pub fn retry_delay_secs(&self, attempt_no: i32) -> Option<u64> {
        if !self.is_lead || !self.schema.retryable {
            return None;
        }
        // The first claim is attempt 1. The first retry has index 0.
        let index = usize::try_from(attempt_no).ok()?.checked_sub(1)?;
        soft_retry_delay_secs(index)
    }
}

/// Every **definite** in-band refusal in one conversation's outcome.
///
/// # What makes a refusal definite
///
/// The receiver gave a reply code. That is the entire test, and it is the same
/// discriminator [`classify_wire`] uses to choose between `mark_failed` and
/// `mark_indeterminate`:
///
/// * A `5xx` or `4xx` at `RCPT TO`, at `MAIL FROM`, or at the `DATA` command —
///   the body was never offered and the receiver said why.
/// * A coded refusal after the terminating dot — the receiver read the message
///   and said no.
///
/// # What this function refuses to return
///
/// * **A conversation that went quiet after the body** (`Stage::Data` with no
///   code). The message may be sitting in a queue at the far end. Calling that
///   a bounce would move a campaign's bounce rate — and possibly pause the
///   campaign — over a dropped TCP connection, and suppress a prospect who is
///   reachable. This is the one case the whole module is arranged around and
///   it returns nothing at all.
/// * **An accepted send.** A `2xx` after the dot is not a bounce even if some
///   recipient was refused earlier: the message was delivered to somebody, and
///   the per-recipient refusals are still on `send_attempt` and in the
///   transcript.
/// * **Anything `schema_class` declines** — a throttle, an authentication
///   failure, a protocol error, an unreadable reply. Those are facts about
///   *us*, and each one is recorded in full elsewhere. What none of them does
///   is move a bounce rate or suppress a stranger.
#[must_use]
pub fn in_band_refusals(outcome: &SendOutcome, lead_recipient: &str) -> Vec<InBandRefusal> {
    if outcome.accepted {
        return Vec::new();
    }
    // ── the line this function does not cross ───────────────────────────────
    if outcome.stage == Stage::Data && outcome.code.is_none() {
        return Vec::new();
    }

    // The per-recipient refusals, when the receiver named them. `RCPT TO` is
    // issued one address at a time precisely so each rejection is attributable,
    // and a bounce is a fact about one address rather than about a send.
    if !outcome.rejected.is_empty() {
        return outcome
            .rejected
            .iter()
            .filter_map(|rejected| {
                in_band_refusal(
                    &rejected.address,
                    lead_recipient,
                    rejected.code,
                    rejected.enhanced,
                    &rejected.message,
                    &rejected.verdict,
                )
            })
            .collect();
    }

    // No per-recipient list: the receiver refused the transaction rather than
    // an address — at `MAIL FROM`, at the `DATA` command, or after the dot. The
    // address it is a fact about is the one this send exists to reach.
    outcome
        .verdict
        .as_ref()
        .and_then(|verdict| {
            in_band_refusal(
                lead_recipient,
                lead_recipient,
                outcome.code,
                outcome.enhanced,
                &outcome.message,
                verdict,
            )
        })
        .into_iter()
        .collect()
}

/// One refusal, or `None` when it is not one this product will act on.
fn in_band_refusal(
    address: &str,
    lead_recipient: &str,
    code: Option<u16>,
    enhanced: Option<EnhancedStatus>,
    text: &str,
    verdict: &Verdict,
) -> Option<InBandRefusal> {
    // No code, no bounce. A `RejectedRecipient` can carry `None` here when the
    // socket died between the command and the reply, and that is a dropped
    // connection wearing a refusal's clothes.
    let code = code?;
    // The judgement is `tp_domain`'s and the translation is `tp_db`'s. This
    // function has no opinion of its own and is not permitted one.
    let schema = bounce_repo::schema_class(verdict)?;
    Some(InBandRefusal {
        recipient: address.to_owned(),
        is_lead: address.trim().eq_ignore_ascii_case(lead_recipient.trim()),
        schema,
        smtp_code: Some(i32::from(code)),
        enhanced_code: enhanced.map(|status| status.to_string()),
        diagnostic_text: diagnostic_with_meaning(text, enhanced),
    })
}

/// The receiver's words, plus what the enhanced code means in RFC 3463's
/// registry.
///
/// Stored rather than looked up at read time because the registry is a
/// judgement of ours that can change, and the sentence an operator was shown
/// when a lead was suppressed should not silently become a different sentence.
fn diagnostic_with_meaning(text: &str, enhanced: Option<EnhancedStatus>) -> String {
    let mut out = text.trim().to_owned();
    if let Some(status) = enhanced
        && let Some(meaning) = status.meaning()
    {
        out.push_str(" [");
        out.push_str(&status.to_string());
        out.push_str(": ");
        out.push_str(meaning);
        out.push(']');
    }
    truncate(&out, 1_800)
}

/// The `send_attempt.failure_stage` vocabulary.
const fn stage_word(stage: Stage) -> &'static str {
    match stage {
        Stage::Connect => "connect",
        Stage::Tls => "tls",
        Stage::Auth => "auth",
        Stage::MailFrom => "mail_from",
        Stage::RcptTo => "rcpt_to",
        Stage::Data => "data",
        _ => "unknown",
    }
}

/// A stable failure code that names both the stage and the classification.
fn refusal_code(stage: Stage, verdict: Option<&Verdict>) -> String {
    match verdict {
        Some(verdict) => format!(
            "smtp_{}_{}",
            stage_word(stage),
            verdict.classification.code()
        ),
        None => format!("smtp_{}_refused", stage_word(stage)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript() -> SmtpTranscript {
        SmtpTranscript {
            started_at: DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
                .map(|at| at.with_timezone(&Utc))
                .unwrap_or_default(),
            finished_at: None,
            host: "smtp.example.com".to_owned(),
            port: 587,
            remote_addr: None,
            tls: None,
            esmtp_capabilities: Vec::new(),
            wire: Vec::new(),
            exchanges: Vec::new(),
            truncated: false,
        }
    }

    fn outcome(accepted: bool, stage: Stage, code: Option<u16>) -> tp_mail::smtp::SendOutcome {
        tp_mail::smtp::SendOutcome {
            accepted,
            code,
            enhanced: None,
            message: "text".to_owned(),
            stage,
            verdict: None,
            accepted_recipients: Vec::new(),
            rejected: Vec::new(),
        }
    }

    #[test]
    fn only_the_refused_lead_can_supply_a_bounce_lead_id() {
        use tp_domain::smtp::classify::classify;
        use tp_domain::smtp::status::ReplyCode;

        let lead_id = LeadId::new();
        let lead = "lead@example.test";
        let text = "5.1.1 user unknown";
        let status = EnhancedStatus::find_in(text);
        let verdict = classify(ReplyCode::new(550), status, text, Stage::RcptTo);
        for (recipient, expected) in [
            (" Lead@EXAMPLE.test ", Some(lead_id)),
            ("cc@example.test", None),
            ("bcc@example.test", None),
            ("lead@another.test", None),
        ] {
            let refusal = in_band_refusal(recipient, lead, Some(550), status, text, &verdict)
                .expect("a 550 user unknown reply identifies a refused recipient");
            assert_eq!(refusal.attributed_lead(Some(lead_id)), expected);
            assert_eq!(refusal.attributed_lead(None), None);
        }
    }

    #[test]
    fn a_two_hundred_and_fifty_after_the_dot_is_the_only_road_to_sent() {
        let verdict = classify_wire(
            &Wire::Completed(Ok(outcome(true, Stage::Data, Some(250)))),
            &transcript(),
        );
        assert_eq!(verdict.kind, WireKind::Accepted);
        assert_eq!(verdict.smtp_code, Some(250));
        assert!(!verdict.definitely_not_delivered);
    }

    #[test]
    fn a_refusal_before_the_body_is_a_definite_failure() {
        for stage in [Stage::MailFrom, Stage::RcptTo] {
            let verdict = classify_wire(
                &Wire::Completed(Ok(outcome(false, stage, Some(550)))),
                &transcript(),
            );
            assert_eq!(verdict.kind, WireKind::Refused, "{stage:?}");
            assert!(
                verdict.definitely_not_delivered,
                "the body was never offered at {stage:?}"
            );
        }
    }

    #[test]
    fn a_refusal_after_the_dot_with_a_code_is_still_definite() {
        // The server read the whole message and said no. That is a fact, not a
        // mystery, and calling it indeterminate would leave a dead send in a
        // queue forever.
        let verdict = classify_wire(
            &Wire::Completed(Ok(outcome(false, Stage::Data, Some(552)))),
            &transcript(),
        );
        assert_eq!(verdict.kind, WireKind::Refused);
        assert_eq!(verdict.smtp_code, Some(552));
    }

    #[test]
    fn a_drop_after_the_dot_with_no_code_is_indeterminate_and_never_failure() {
        // The single most important branch in this module. The message may be
        // in a queue at the far end; a retry duplicates it and a failure
        // under-reports it.
        let verdict = classify_wire(
            &Wire::Completed(Ok(outcome(false, Stage::Data, None))),
            &transcript(),
        );
        assert_eq!(verdict.kind, WireKind::Unknown);
        assert!(
            !verdict.definitely_not_delivered,
            "nothing about this outcome is definite"
        );
        assert_eq!(verdict.failure_stage(), Some("post_dot"));
        assert!(!verdict.retryable, "a retry here duplicates the message");
    }

    #[test]
    fn a_timeout_before_data_is_a_failure_and_after_data_is_not() {
        let before = classify_wire(&Wire::TimedOut, &transcript());
        assert_eq!(before.kind, WireKind::Refused);
        assert!(before.retryable);

        let mut started = transcript();
        started.exchanges.push(tp_mail::smtp::transcript::Exchange {
            at_ms: 1,
            command: "DATA".to_owned(),
            stage: "data".to_owned(),
            code: Some(354),
            enhanced: None,
            lines: vec!["354 go ahead".to_owned()],
            classification: None,
            reason: None,
        });
        let after = classify_wire(&Wire::TimedOut, &started);
        assert_eq!(after.kind, WireKind::Unknown);
        assert!(!after.retryable);
    }

    #[test]
    fn only_failure_and_not_attempted_hand_the_ceiling_back() {
        assert!(
            Disposition::Failed {
                code: "x".to_owned(),
                message: String::new(),
                smtp_code: None,
                retryable: false,
            }
            .releases_ceiling()
        );
        assert!(
            Disposition::NotAttempted {
                code: "x".to_owned(),
                message: String::new(),
            }
            .releases_ceiling()
        );
        assert!(
            !Disposition::Sent {
                smtp_code: Some(250),
                response: String::new(),
            }
            .releases_ceiling()
        );
        assert!(
            !Disposition::Indeterminate {
                code: "x".to_owned(),
                message: String::new(),
            }
            .releases_ceiling(),
            "the message probably went out; returning the slot would over-send"
        );
    }

    #[test]
    fn the_enhanced_status_is_reported_with_its_registry_meaning() {
        let status = EnhancedStatus::new(5, 7, 1).expect("a well-formed status");
        let line = describe("refused", "550 5.7.1 Access denied", Some(status));
        assert!(line.contains("5.7.1"), "{line}");
        assert!(
            status
                .meaning()
                .is_some_and(|meaning| line.contains(meaning)),
            "the registry meaning is the part that helps: {line}"
        );
        assert!(
            line.contains("Access denied"),
            "the server's own words survive: {line}"
        );
    }

    #[test]
    fn a_seed_is_stable_for_one_send() {
        let id = uuid::Uuid::new_v4();
        assert_eq!(seed_from(id), seed_from(id));
    }

    #[test]
    fn truncation_lands_on_a_character_boundary() {
        let text = "é".repeat(100);
        let cut = truncate(&text, 15);
        assert!(cut.len() <= 18, "{}", cut.len());
        assert!(cut.ends_with('…'));
    }

    // ── merge-tag values ────────────────────────────────────────────────────

    /// A lead with nothing filled in. Every merge-tag test starts here and sets
    /// only the fields it is about, so a test that says "this renders" is not
    /// quietly leaning on a neighbouring column.
    fn bare_lead() -> lead_repo::LeadRow {
        let epoch = DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
            .map(|at| at.with_timezone(&Utc))
            .unwrap_or_default();
        lead_repo::LeadRow {
            id: LeadId::new(),
            workspace_id: WorkspaceId::new(),
            email: Some("dana@northwind.example".to_owned()),
            email_normalized: Some("dana@northwind.example".to_owned()),
            email_sha256: None,
            identity_key: None,
            first_name: None,
            last_name: None,
            full_name: None,
            title: None,
            seniority: None,
            department: None,
            phone: None,
            linkedin_url: None,
            company_name: None,
            company_domain: None,
            website: None,
            industry: None,
            employee_count: None,
            city: None,
            state: None,
            country: None,
            timezone_tz: None,
            timezone_source: "unknown".to_owned(),
            email_status: "unverified".to_owned(),
            email_status_source: "none".to_owned(),
            email_status_sub: None,
            email_checked_at: None,
            label_id: None,
            owner_user_id: None,
            consent_basis: "legitimate_interest".to_owned(),
            consent_source: None,
            custom: serde_json::Value::Object(serde_json::Map::new()),
            list_ids: Vec::new(),
            sent_count: 0,
            open_count: 0,
            click_count: 0,
            reply_count: 0,
            bounce_count: 0,
            first_contacted_at: None,
            last_contacted_at: None,
            last_engaged_at: None,
            active_campaign_count: 0,
            suppressed_at: None,
            suppression_entry_id: None,
            source_kind: "manual".to_owned(),
            created_by_import_batch_id: None,
            merged_into_lead_id: None,
            sequence_paused_at: None,
            deleted_at: None,
            delete_reason_code: None,
            recoverable_until: None,
            row_version: 1,
            created_at: epoch,
            updated_at: epoch,
        }
    }

    /// The catalogue and the reader table are one thing in two places, and this
    /// is the seam that keeps them one thing.
    ///
    /// The break it catches: a `Builtin` added to `sequence::BUILTINS` — which
    /// immediately makes `capture_variables` accept `{{that_name}}` and
    /// `coverage` report on it — with no reader here, so every send of a
    /// template using it is blocked at run time for a token the editor said was
    /// fine. It also catches the reverse, a reader for a name no template can
    /// legally contain. Five names were in exactly the first state before this
    /// table existed.
    #[test]
    fn builtin_readers_cover_the_catalogue() {
        let readers: std::collections::BTreeSet<&str> =
            BUILTIN_READERS.iter().map(|(key, _)| *key).collect();
        let catalogue: std::collections::BTreeSet<&str> =
            sequence::BUILTINS.iter().map(|entry| entry.key).collect();
        assert_eq!(
            catalogue, readers,
            "every name `capture_variables` accepts must be one `render_context` can fill"
        );
    }

    /// The bug this whole section exists for: `{{company_size}}` is a live
    /// custom field, the lead has a value, and the value is what goes in the
    /// email.
    ///
    /// The break it catches: layer 1 of `render_context` being removed,
    /// short-circuited, or never reached — which is the state the renderer was
    /// in, and which made every custom token either block the send or silently
    /// render the author's fallback to every prospect.
    #[test]
    fn a_custom_token_renders_the_leads_own_value() {
        let mut lead = bare_lead();
        lead.first_name = Some("Dana".to_owned());
        lead.custom = serde_json::json!({ "company_size": "40-60 engineers" });

        let context = render_context(&lead, "dana@northwind.example");
        let rendered = render_body(
            "Hi {{first_name}}, how are {{company_size}} finding onboarding?",
            &context,
            7,
        )
        .expect("a lead with the value renders");
        assert_eq!(
            rendered, "Hi Dana, how are 40-60 engineers finding onboarding?",
            "the lead's own value, not the fallback and not a hole"
        );
    }

    /// `->>` semantics, because the pre-flight coverage count is computed with
    /// that operator and has to mean the same thing this renderer does.
    ///
    /// The break it catches: reaching for `Value::to_string()` uniformly, which
    /// would put `"40-60 engineers"` — quotes and all — into a real email; or
    /// treating JSON `null` or `""` as a value, which would make `coverage`
    /// report a lead as covered and then render "Hi ,".
    #[test]
    fn custom_values_render_the_way_the_sql_operator_reads_them() {
        let mut lead = bare_lead();
        lead.custom = serde_json::json!({
            "text": "40-60 engineers",
            "number": 42,
            "flag": true,
            "nothing": null,
            "blank": "   ",
        });
        let context = render_context(&lead, "dana@northwind.example");

        assert_eq!(context.lookup("text"), Some("40-60 engineers"));
        assert_eq!(context.lookup("number"), Some("42"));
        assert_eq!(context.lookup("flag"), Some("true"));
        assert_eq!(
            context.lookup("nothing"),
            None,
            "`custom ->> 'nothing'` is SQL NULL, so the tag is unresolved"
        );
        assert_eq!(
            context.lookup("blank"),
            None,
            "coverage counts `btrim(…) <> ''`; a blank must not resolve here either"
        );
    }

    /// The documented decision, pinned: an unknown token with no fallback stops
    /// the message, and the operator's escape hatch is the fallback syntax.
    ///
    /// The break it catches: someone softening the rule to "render blank" or
    /// "render the literal" — the two outcomes the doc comment on
    /// `render_context` argues against — and shipping "Hi ," or
    /// `Hi {{company_size}}` to a prospect. The second half catches the
    /// opposite over-correction, a renderer that blocks even when the author
    /// wrote the fallback the syntax offers.
    #[test]
    fn an_unknown_token_blocks_the_send_and_a_fallback_is_the_way_out() {
        let mut lead = bare_lead();
        lead.first_name = Some("Dana".to_owned());
        let context = render_context(&lead, "dana@northwind.example");

        let error = render_body("Hi {{first_name}}, about {{company_size}}", &context, 7)
            .expect_err("an unfillable token must not produce a message");
        let message = error.to_string();
        assert!(
            message.contains("company_size"),
            "the refusal names the variable: {message}"
        );
        assert!(
            message.contains("dana@northwind.example"),
            "the refusal names the lead, or it is not actionable: {message}"
        );

        assert_eq!(
            render_body(
                "Hi {{first_name}}, about {{company_size|your team}}",
                &context,
                7
            )
            .expect("a fallback is the author's way to send anyway"),
            "Hi Dana, about your team",
        );
    }

    /// A held send has to be findable, or "we blocked it" is the same as "it
    /// vanished".
    ///
    /// The break it catches: routing a render failure back through
    /// `SendError::Content`, which buries it under `send_content_invalid`
    /// alongside "the MIME would not build" in both the failed row and
    /// `outhey_send_not_attempted_total`. The second half is the other
    /// direction — copy that genuinely does not parse must keep the content
    /// code, or the new one stops meaning anything.
    #[test]
    fn a_held_send_is_coded_apart_from_broken_copy() {
        let context = render_context(&bare_lead(), "dana@northwind.example");

        let held = render_body("Hi {{company_size}}", &context, 7)
            .map_err(|error| render_failure("text body", &error))
            .expect_err("no value, no fallback");
        assert_eq!(held.code(), "send_blocked_missing_variable");
        let message = held.to_string();
        assert!(message.contains("text body"), "{message}");
        assert!(message.contains("company_size"), "{message}");
        assert!(
            message.contains("has no value"),
            "the operator is told the lead is empty, not that they mistyped: {message}"
        );

        let broken = render_body("Hi {{first_name}", &context, 7)
            .map_err(|error| render_failure("subject", &error))
            .expect_err("an unclosed tag is copy that does not parse");
        assert_eq!(broken.code(), "send_content_invalid");
    }

    /// Precedence, both halves.
    ///
    /// The break it catches: dropping the catalogue exclusion in layer 1 so that
    /// insertion order decides. The first half would still pass — layer 2
    /// overwrites — which is exactly why the second half is here: with the
    /// column empty, layer 2 inserts nothing, and a renderer without the
    /// exclusion would quietly serve `Contoso` from the custom document for
    /// this lead while `coverage` counted the same lead as having no
    /// `company_name` at all.
    #[test]
    fn a_catalogue_name_is_never_served_from_the_custom_document() {
        let mut lead = bare_lead();
        lead.company_name = Some("Northwind".to_owned());
        lead.custom = serde_json::json!({ "company_name": "Contoso" });
        let context = render_context(&lead, "dana@northwind.example");
        assert_eq!(
            render_body("about {{company_name}}", &context, 7).expect("the column renders"),
            "about Northwind",
            "the built-in wins the collision"
        );

        let mut empty = bare_lead();
        empty.company_name = None;
        empty.custom = serde_json::json!({ "company_name": "Contoso" });
        let context = render_context(&empty, "dana@northwind.example");
        assert_eq!(
            context.lookup("company_name"),
            None,
            "a catalogue name with no column value is unresolved, not filled from `custom`"
        );
        assert!(
            render_body("about {{company_name}}", &context, 7).is_err(),
            "and the send is blocked rather than personalised from the wrong source"
        );
    }

    /// The two catalogue names that are not plain columns.
    ///
    /// The break it catches: `location` wired to a single column (it is the
    /// first non-empty of city, state, country, matching the `coalesce` the
    /// coverage query uses), or `personalization` wired to a column that does
    /// not exist — it is the one built-in whose source is the custom document,
    /// and the layer-1 exclusion means nothing else can supply it.
    #[test]
    fn location_and_personalization_resolve_from_their_real_sources() {
        let mut lead = bare_lead();
        lead.city = Some("   ".to_owned());
        lead.state = None;
        lead.country = Some("Portugal".to_owned());
        lead.custom = serde_json::json!({ "personalization": "your talk at RustConf" });
        let context = render_context(&lead, "dana@northwind.example");

        assert_eq!(
            context.lookup("location"),
            Some("Portugal"),
            "a blank city is skipped, exactly as `nullif(btrim(city), '')` skips it"
        );
        assert_eq!(
            context.lookup("personalization"),
            Some("your talk at RustConf")
        );
    }

    /// `{{email}}` is the address the envelope carries, not the column.
    ///
    /// The break it catches: reading `lead.email` here. A lead whose usable
    /// address is only in `email_normalized` is addressed at one string and told
    /// about another, and the body's "we mailed you at …" line becomes a lie.
    #[test]
    fn the_email_token_is_the_address_the_send_is_addressed_to() {
        let mut lead = bare_lead();
        lead.email = Some("Dana+Tag@Northwind.example".to_owned());
        let context = render_context(&lead, "dana@northwind.example");
        assert_eq!(context.lookup("email"), Some("dana@northwind.example"));
    }
}
