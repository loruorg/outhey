//! The job that actually fetches mail.
//!
//! # What was missing
//!
//! `services::imap::IdleSupervisor::dispatch` has always enqueued
//! [`crate::services::imap::SYNC_JOB_KIND`], and nothing claimed it. Rows piled
//! up in `job` forever. Downstream of that gap: no reply reached the unified
//! inbox, the DSN gate had nothing to gate, ARF reports arrived down the same
//! dead pipe, and the reply classifier and agent never ran. This module is the
//! missing claimant. It does one thing — turn "the folder changed" into one
//! `inbox.ingest` per message — and everything it touches already existed.
//!
//! # The three properties that decide whether this is safe against a real
//! mailbox
//!
//! **1. `UIDVALIDITY` is never trusted.** A UID means nothing except in the
//! epoch it was issued in. If the server's `UIDVALIDITY` has changed — a
//! Dovecot index rebuild, a migration, a restore from backup — then resuming
//! from the stored watermark would skip real mail *silently*, which is the
//! worst failure this file can have because nothing anywhere reports it.
//! [`tp_mail::imap::fetch::plan`] models this, and a change is handled
//! explicitly: [`tp_db::repo::mailbox::record_uid_validity_change`] resets the
//! cursor, increments `resync_generation` and opens a bounded backfill window,
//! and the run stops there. The next run starts from the bottom of the new
//! epoch, one bounded page at a time.
//!
//! **2. Work per run is bounded.** A mailbox with fifty thousand unread
//! messages must not be one job. Where the server reports `UIDNEXT` the fetch
//! range is *closed* — `first:last`, never `first:*` — so one run transfers at
//! most [`MAX_MESSAGES_PER_RUN`] messages' headers whatever the folder holds.
//! A job that cannot finish is a job that retries forever and never delivers
//! anything. When a page leaves work behind, the run enqueues its own
//! continuation, so "leave the rest" does not mean "lose the rest".
//!
//! **3. The watermark never passes a message that was not enqueued.** Messages
//! are handled in ascending UID order and the watermark is the *contiguous
//! prefix* of successes: the first failure stops the loop and the cursor is
//! recorded at the last message that really did reach the queue. Re-fetching a
//! message is free — `inbox.ingest` deduplicates on the UID and on the
//! `Message-ID`, and `InboxService::ingest` reports `Duplicate`. Losing one is
//! not: a reply that was never enqueued is simply gone.
//!
//! # Bodies are fetched for messages we do not already have
//!
//! Headers first, always (`BODY.PEEK[HEADER]` — `PEEK`, so syncing does not
//! mark a person's mail as read). A `Message-ID` already stored in `message`
//! means the body is already in the database, so the body is not transferred
//! again. That is the same economy `fetch::revalidate` describes, applied on
//! every plan rather than only after a `UIDVALIDITY` change.
//!
//! # This module registers itself, and nothing else
//!
//! [`register`] mirrors `complaint_ingest::register`. `src/jobs.rs` owns the
//! call and the declared-kinds list; a handler registered without being
//! declared there fails the build, which is the guard that makes this kind of
//! gap loud instead of silent.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Duration as ChronoDuration;
use secrecy::SecretString;
use tp_db::queue::Enqueue;
use tp_db::repo::mailbox::{self as repo, CredentialPurpose, MailboxCredentialId};
use tp_db::repo::message as message_repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, WorkspaceId};
use tp_mail::imap::fetch::{FetchPlan, HeaderSummary, SyncCursor};
use tp_mail::imap::{self, ImapCredentials, ImapEndpoint, ImapSession};
use tp_mail::mime::{ParsedMessage, Sanitizer};

use crate::AppCtx;
use crate::jobs::complaint_ingest;
use crate::jobs::mailbox_probe::{KeyringOpener, SecretOpener, UnavailableOpener};
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::jobs::reply_ingest::{self, IngestPayload};
use crate::services::domain::egress_guard;
use crate::services::imap::{POLL_INTERVAL, SYNC_JOB_KIND, SyncPayload};
use crate::services::inbox::InboundMessage;
use crate::services::mailbox;

/// The `job.kind` this handler claims.
///
/// Defined *as* the producer's constant rather than as a second copy of the
/// string. The two halves of a queue are joined by an exact name, and a
/// producer and a consumer that disagree by one character produce no error at
/// all — just rows nothing claims. That is the defect this module exists to
/// close, so it is closed at compile time here.
pub const KIND: &str = SYNC_JOB_KIND;

/// The most messages one run will take.
///
/// The bound that makes this job finishable. Fifty thousand unread messages is
/// a real mailbox, and a run that tried to drain it would exceed its lease,
/// have its work reclaimed underneath it, and start again from the beginning
/// forever — delivering nothing on any attempt.
pub const MAX_MESSAGES_PER_RUN: u32 = 200;

/// The largest body this will carry into a job payload, per part.
///
/// A payload is a `jsonb` column read by the ingest handler; a ten-megabyte
/// newsletter helps nobody and a queue row is not a mail store. Truncation is
/// on a character boundary and is visible in the stored body.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// How far back a `UIDVALIDITY` change re-reads.
///
/// Mirrors the column comment on `mailbox_folder.backfill_from`: an unbounded
/// refetch of a large mailbox is a multi-hour stall that looks like a hang, and
/// anything older is already stored and keyed by `Message-ID`.
pub const BACKFILL_WINDOW_DAYS: i64 = 30;

/// Headers kept verbatim on the ingested message.
///
/// Not "all of them": the payload is stored and this is a list of the headers
/// something downstream actually reads. `Delivered-To`, `X-Original-To` and
/// `X-Envelope-To` are load-bearing — `bounce_dsn::our_addresses` and
/// `verp_candidates` read them to tie an asynchronous bounce back to the send
/// that caused it, and a DSN whose envelope recipient we dropped is a bounce
/// that correlates to nothing.
pub const PRESERVED_HEADERS: &[&str] = &[
    "Delivered-To",
    "X-Original-To",
    "X-Envelope-To",
    "Return-Path",
    "Auto-Submitted",
    "X-Auto-Response-Suppress",
    "Precedence",
    "List-Id",
    "List-Unsubscribe",
    "Authentication-Results",
    "X-Failed-Recipients",
    "Content-Type",
];

// ── the bounded page ────────────────────────────────────────────────────────

/// The UID window one run will read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// The first UID in the window.
    pub first: u32,
    /// The last UID, when the server told us enough to close the range.
    ///
    /// `None` is the open `first:*` form, used only against a server that did
    /// not report `UIDNEXT`. A closed range is strictly better: it bounds the
    /// *transfer*, where the open form bounds only what we keep.
    pub last: Option<u32>,
}

impl Page {
    /// The `UID FETCH` sequence set.
    #[must_use]
    pub fn range(&self) -> String {
        match self.last {
            Some(last) => format!("{}:{last}", self.first),
            None => format!("{}:*", self.first),
        }
    }

    /// Does this window have a known upper bound?
    ///
    /// Only a closed window licenses advancing the watermark to its end: it
    /// proves there is no UID in `first..=last` we have not looked at.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.last.is_some()
    }
}

/// The window to read for a plan, capped at `page` messages.
///
/// Pure, and the reason the bound is testable without a mailbox. `None` means
/// there is nothing to fetch.
#[must_use]
pub fn page_for(
    plan: &FetchPlan,
    cursor: SyncCursor,
    uid_next: Option<u32>,
    page: u32,
) -> Option<Page> {
    let page = page.max(1);
    let first = match plan {
        FetchPlan::UpToDate => return None,
        FetchPlan::Incremental { .. } => cursor.last_seen_uid.saturating_add(1),
        FetchPlan::Initial { limit, .. } => match uid_next {
            Some(next) if next > *limit => next.saturating_sub(*limit),
            _ => 1,
        },
        // A re-map starts at the bottom of the new epoch, because every UID we
        // held belongs to the old one.
        FetchPlan::Revalidate { .. } => 1,
    };
    // UIDNEXT is one past the highest UID the server will report, so the
    // ceiling is one below it. Without UIDNEXT there is no arithmetic that is
    // guaranteed to reach a message — UIDs are sparse — so the open form is
    // used and the cap is enforced on the count of what comes back instead.
    let last = uid_next.map(|next| {
        first
            .saturating_add(page)
            .saturating_sub(1)
            .min(next.saturating_sub(1))
            .max(first)
    });
    Some(Page { first, last })
}

/// Is there more beyond this page?
///
/// Used to decide whether the run enqueues its own continuation. A page that
/// left work behind and did not say so is a folder that stops syncing until the
/// next IDLE notification, which for a quiet-then-busy mailbox is exactly
/// backwards.
#[must_use]
pub fn more_after(page: Page, uid_next: Option<u32>, truncated: bool) -> bool {
    match (page.last, uid_next) {
        (Some(last), Some(next)) => last.saturating_add(1) < next,
        _ => truncated,
    }
}

/// What one run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct SyncReport {
    /// Messages in the page.
    pub seen: usize,
    /// `inbox.ingest` jobs enqueued.
    pub enqueued: usize,
    /// Messages whose `Message-ID` is already stored, so no body was pulled.
    pub already_stored: usize,
    /// Messages skipped because they did not parse. Counted, never silent.
    pub unparseable: usize,
    /// The watermark recorded for the next run.
    pub watermark: u32,
    /// The epoch that watermark belongs to.
    pub uid_validity: u32,
    /// Whether this run handled a `UIDVALIDITY` change and stopped.
    pub revalidated: bool,
    /// Whether a continuation was enqueued.
    pub more_pending: bool,
}

// ── the handler ─────────────────────────────────────────────────────────────

/// Fetch what is new in one folder.
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxSyncHandler;

#[async_trait]
impl JobHandler for MailboxSyncHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload = SyncPayload::from_envelope(job)
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "mailbox.sync acts for one workspace")
        })?;
        if ctx.config().egress.offline_mode {
            return Err(JobError::permanent(
                "offline_mode",
                "TP_OFFLINE_MODE is on; this instance does not open mailboxes.",
            ));
        }
        let report = SyncRunner::new(ctx.clone())
            .run(
                workspace,
                payload.mailbox_id,
                repo::MailboxFolderId::from_uuid(payload.folder_id),
            )
            .await?;
        Ok(if report.enqueued == 0 && !report.revalidated {
            Outcome::NoOp("no new mail in this folder")
        } else {
            Outcome::Done
        })
    }

    /// One authenticated session, one bounded page of headers, at most
    /// [`MAX_MESSAGES_PER_RUN`] bodies, and the enqueues.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(5))
    }

    /// Nothing here puts a message on the wire, and every step is idempotent:
    /// the enqueue deduplicates on `(folder, uid_validity, uid)`, ingestion
    /// deduplicates again on the UID and the `Message-ID`, and the cursor
    /// advance is a `greatest()`. A reclaimed lease re-fetches at worst.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }

    /// Each run holds one IMAP socket. The per-process ceiling keeps a worker
    /// box from opening one per queued folder the moment an estate wakes up.
    fn max_concurrency(&self) -> u32 {
        8
    }
}

/// Register this module's handler.
///
/// `src/jobs.rs` calls this and lists `mailbox.sync` in its declared kinds. A
/// kind registered but not declared fails the build in both directions, which
/// is why this run is short instead of another silent gap.
pub fn register(
    registry: &mut crate::jobs::JobRegistry,
) -> Result<(), crate::jobs::registry::DuplicateKind> {
    registry.register(Arc::new(MailboxSyncHandler))
}

// ── the runner ──────────────────────────────────────────────────────────────

/// Drives one folder's sync.
///
/// Separate from the handler so a test can supply its own credential opener,
/// the same seam `ProbeRunner` uses.
#[derive(Debug, Clone)]
pub struct SyncRunner {
    ctx: AppCtx,
    opener: Arc<dyn SecretOpener>,
}

impl SyncRunner {
    /// Build a runner over this instance's keyring.
    ///
    /// An instance with no keyring gets `UnavailableOpener`, which refuses by
    /// name rather than authenticating with an empty password.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        let opener: Arc<dyn SecretOpener> = match ctx.keyring() {
            Some(keyring) => Arc::new(KeyringOpener::new(Arc::clone(keyring))),
            None => Arc::new(UnavailableOpener),
        };
        Self { ctx, opener }
    }

    /// Supply a different credential opener.
    #[must_use]
    pub fn with_opener(mut self, opener: Arc<dyn SecretOpener>) -> Self {
        self.opener = opener;
        self
    }

    /// Sync one folder.
    ///
    /// Boxed because the body holds an authenticated session, a page of headers
    /// and a page of bodies, and this is awaited from the worker's own future.
    ///
    /// # Errors
    ///
    /// A retryable error when the provider or the database was the problem, a
    /// permanent one when the mailbox, the folder or the credential means this
    /// job can never succeed. In both cases any progress already made is
    /// recorded before the error is returned.
    pub async fn run(
        &self,
        workspace: WorkspaceId,
        mailbox_id: MailboxId,
        folder_id: repo::MailboxFolderId,
    ) -> Result<SyncReport, JobError> {
        Box::pin(self.sync(workspace, mailbox_id, folder_id)).await
    }

    /// The sync proper. See [`SyncRunner::run`].
    #[allow(
        clippy::too_many_lines,
        reason = "one linear pipeline — open, select, plan, page, enqueue, record the watermark \
                  — whose every step's guard depends on the one before it. The three properties \
                  this file exists to hold (the UIDVALIDITY branch, the bounded page, and the \
                  watermark being the contiguous prefix of successes) are only checkable by \
                  reading them in order against each other"
    )]
    async fn sync(
        &self,
        workspace: WorkspaceId,
        mailbox_id: MailboxId,
        folder_id: repo::MailboxFolderId,
    ) -> Result<SyncReport, JobError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);

        // ── what we are syncing ─────────────────────────────────────────────
        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        let row = repo::find(&mut conn, workspace, mailbox_id)
            .await
            .map_err(map_db)?
            .ok_or_else(|| JobError::permanent("mailbox_gone", "no such mailbox"))?;
        let folder = repo::folders(&mut conn, workspace, mailbox_id)
            .await
            .map_err(map_db)?
            .into_iter()
            .find(|candidate| candidate.id == folder_id)
            .ok_or_else(|| {
                JobError::permanent(
                    "folder_gone",
                    "this folder is no longer registered on this mailbox",
                )
            })?;
        let credentials = self.imap_credentials(&mut conn, workspace, &row).await?;
        drop(conn);

        // ── open the mailbox ────────────────────────────────────────────────
        let guard = egress_guard(self.ctx.config())
            .map_err(|error| JobError::retryable("egress_unavailable", error.to_string()))?;
        let tls = mailbox::mail_tls(self.ctx.config())
            .await
            .map_err(|error| JobError::retryable("tls_unavailable", error.to_string()))?;
        let endpoint = imap_endpoint(&row)?;
        let mut session = ImapSession::connect(guard.as_ref(), &tls, &endpoint, &credentials)
            .await
            .map_err(|error| match error {
                // A rejected credential will be rejected identically on every
                // attempt; burning the retry budget on it delays the transient
                // failures that the budget is for. The probe is what re-tests a
                // credential, and it moves the mailbox out of `active`.
                tp_mail::MailError::Auth(_) => {
                    JobError::permanent("imap_auth_rejected", error.to_string())
                }
                other => JobError::retryable("imap_unavailable", other.to_string()),
            })?;

        let outcome = self
            .sync_open(
                &mut session,
                &scope,
                workspace,
                &row,
                &folder,
                MAX_MESSAGES_PER_RUN,
                now,
            )
            .await;
        session.logout().await;
        outcome
    }

    /// Everything that happens with the session open.
    #[allow(
        clippy::too_many_arguments,
        reason = "the identifiers that scope every statement (workspace, mailbox row, folder \
                  row) plus the injected clock reading and page size; bundling them into a \
                  struct would hide the tenancy arguments that are the point of passing them"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "see `sync`: the plan branch, the page, the enqueue loop and the watermark \
                  write are one decision and are read as one"
    )]
    async fn sync_open(
        &self,
        session: &mut ImapSession,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        row: &repo::MailboxRow,
        folder: &repo::FolderRow,
        page_size: u32,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<SyncReport, JobError> {
        let (uid_validity, uid_next, exists) =
            imap::fetch::select(session, &folder.folder_raw_name)
                .await
                .map_err(|error| JobError::retryable("imap_select_failed", error.to_string()))?;

        let cursor = SyncCursor {
            uid_validity: u32::try_from(folder.uid_validity).unwrap_or(0),
            last_seen_uid: u32::try_from(folder.last_seen_uid).unwrap_or(0),
        };
        let plan = imap::fetch::plan(cursor, uid_validity, uid_next);
        let mut report = SyncReport {
            watermark: cursor.last_seen_uid,
            uid_validity: uid_validity.unwrap_or(cursor.uid_validity),
            ..SyncReport::default()
        };

        // ── the UIDVALIDITY branch, before anything is fetched ──────────────
        //
        // The server has told us every UID we hold is meaningless. Resuming
        // from the watermark here would skip real mail and report success, so
        // the epoch change is recorded — cursor reset to zero,
        // `resync_generation` incremented, a bounded backfill window opened —
        // and this run stops. The next run reads the new epoch from the bottom,
        // one bounded page at a time, and `inbox.ingest` deduplicates whatever
        // it has already seen.
        if let FetchPlan::Revalidate {
            uid_validity: new_epoch,
            ..
        } = plan
        {
            let backfill_from = now
                .checked_sub_signed(ChronoDuration::days(BACKFILL_WINDOW_DAYS))
                .unwrap_or(now);
            let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
            repo::record_uid_validity_change(
                &mut conn,
                workspace,
                folder.id,
                i64::from(new_epoch),
                backfill_from,
                now,
            )
            .await
            .map_err(map_db)?;
            drop(conn);
            report.revalidated = true;
            report.uid_validity = new_epoch;
            report.watermark = 0;
            report.more_pending = exists > 0;
            if report.more_pending {
                self.enqueue_continuation(workspace, row.id, folder.id, now)
                    .await?;
            }
            tracing::warn!(
                mailbox = %row.id,
                folder = %folder.id,
                old_uid_validity = cursor.uid_validity,
                new_uid_validity = new_epoch,
                "UIDVALIDITY changed; the folder's UID cursor was reset and a bounded backfill \
                 opened. No message was skipped: the next run re-reads the new epoch from the \
                 bottom and ingestion deduplicates on Message-ID."
            );
            return Ok(report);
        }

        let Some(page) = page_for(&plan, cursor, uid_next, page_size) else {
            // Up to date. The cursor is still touched so `last_sync_at` moves
            // and the folder does not look stalled to an operator.
            self.record_watermark(scope, workspace, folder, cursor.last_seen_uid, false, now)
                .await?;
            return Ok(report);
        };

        // ── one bounded page of headers ─────────────────────────────────────
        let range = page.range();
        let mut headers = imap::fetch::fetch_headers(session, &range)
            .await
            .map_err(|error| JobError::retryable("imap_fetch_failed", error.to_string()))?;
        headers.sort_by_key(|summary| summary.uid);
        let truncated = headers.len() > page_size as usize;
        headers.truncate(page_size as usize);
        report.seen = headers.len();

        // ── what is already stored ──────────────────────────────────────────
        //
        // A `Message-ID` we already hold means the body is already in the
        // database. Skipping the body transfer is the same economy
        // `fetch::revalidate` describes, and it is what keeps a re-read of a
        // large folder cheap.
        let parsed_headers: Vec<(HeaderSummary, Option<String>)> = headers
            .into_iter()
            .map(|summary| {
                let id = ParsedMessage::parse_headers(&summary.headers)
                    .ok()
                    .and_then(|parsed| parsed.message_id);
                (summary, id)
            })
            .collect();

        let mut known: BTreeSet<u32> = BTreeSet::new();
        {
            let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
            for (summary, message_id) in &parsed_headers {
                if let Some(message_id) = message_id
                    && (message_repo::exists_by_mime_id(&mut conn, workspace, message_id)
                        .await
                        .map_err(map_db)?
                        || crate::jobs::placement_test::belongs_to_pool(
                            &mut conn, workspace, row.id, message_id,
                        )
                        .await
                        .map_err(map_db)?)
                {
                    known.insert(summary.uid);
                }
            }
        }
        report.already_stored = known.len();

        let wanted: Vec<u32> = parsed_headers
            .iter()
            .map(|(summary, _)| summary.uid)
            .filter(|uid| !known.contains(uid))
            .collect();
        let bodies: BTreeMap<u32, Vec<u8>> = imap::fetch::fetch_bodies(session, &wanted)
            .await
            .map_err(|error| JobError::retryable("imap_body_fetch_failed", error.to_string()))?
            .into_iter()
            .collect();

        // ── enqueue, in ascending UID order ─────────────────────────────────
        //
        // The watermark is the contiguous prefix of successes: it moves after a
        // message is on the queue and never before. The first failure breaks
        // the loop, the prefix is recorded, and the error is returned so the
        // job retries from exactly there.
        let mut failure: Option<JobError> = None;
        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        for (summary, message_id) in &parsed_headers {
            let uid = summary.uid;
            if known.contains(&uid) {
                report.watermark = uid;
                continue;
            }
            let Some(raw) = bodies.get(&uid) else {
                // The server listed the UID in the header fetch and then did not
                // return its body. Stopping here rather than stepping over it is
                // the whole rule: the watermark must not pass a message we did
                // not enqueue.
                failure = Some(JobError::retryable(
                    "body_missing",
                    format!("the server returned no body for UID {uid}"),
                ));
                break;
            };
            let parsed = match ParsedMessage::parse(raw, Sanitizer::safe()) {
                Ok(parsed) => parsed,
                Err(error) => {
                    // Counted and logged, then stepped over. A message that
                    // cannot be parsed cannot be parsed on the next attempt
                    // either, and blocking the folder on it would cost every
                    // *later* reply — the larger loss by far.
                    report.unparseable = report.unparseable.saturating_add(1);
                    tracing::warn!(
                        mailbox = %row.id,
                        folder = %folder.id,
                        uid,
                        error = %error,
                        "a message did not parse and was skipped; the folder continues"
                    );
                    report.watermark = uid;
                    continue;
                }
            };

            let payload = ingest_payload(
                workspace,
                row.id,
                &folder.folder_raw_name,
                report.uid_validity,
                summary,
                message_id.as_deref(),
                &parsed,
                self.ctx.now(),
            );
            match enqueue_ingest(
                &mut conn,
                &payload,
                folder.id,
                report.uid_validity,
                uid,
                now,
            )
            .await
            {
                Ok(()) => {
                    report.enqueued = report.enqueued.saturating_add(1);
                    report.watermark = uid;
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        drop(conn);

        // A closed page proves there is no UID in `first..=last` we did not
        // look at, so on a clean pass the watermark may jump to the end of the
        // window even when the window was sparse or empty. An open page proves
        // nothing beyond the messages that came back.
        if failure.is_none()
            && page.is_closed()
            && let Some(last) = page.last
        {
            report.watermark = report.watermark.max(last);
        }
        report.more_pending = failure.is_none() && more_after(page, uid_next, truncated);

        if report.watermark > cursor.last_seen_uid {
            self.record_watermark(
                scope,
                workspace,
                folder,
                report.watermark,
                report.more_pending,
                now,
            )
            .await?;
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if report.more_pending {
            self.enqueue_continuation(workspace, row.id, folder.id, now)
                .await?;
        }
        Ok(report)
    }

    /// Store the cursor this run reached.
    async fn record_watermark(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        folder: &repo::FolderRow,
        watermark: u32,
        more_pending: bool,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), JobError> {
        // Due immediately when a page was left behind, so a folder that is
        // catching up is not gated on the next IDLE notification.
        let next_sync_at = if more_pending {
            now
        } else {
            now.checked_add_signed(
                ChronoDuration::from_std(POLL_INTERVAL).unwrap_or_else(|_| ChronoDuration::zero()),
            )
            .unwrap_or(now)
        };
        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        repo::advance_folder_cursor(
            &mut conn,
            workspace,
            folder.id,
            i64::from(watermark),
            None,
            next_sync_at,
            now,
        )
        .await
        .map_err(map_db)
    }

    /// Queue this folder's next page.
    ///
    /// Same lock key as the producer, so two syncs of one mailbox never race on
    /// the cursor, and the same dedupe key, which collapses a burst — the
    /// dedupe applies to *queued* rows, so this continuation is inserted rather
    /// than absorbed by the running job that enqueued it.
    async fn enqueue_continuation(
        &self,
        workspace: WorkspaceId,
        mailbox_id: MailboxId,
        folder_id: repo::MailboxFolderId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), JobError> {
        let job = Enqueue::new(KIND, now)
            .for_workspace(workspace)
            .locked_on(format!("mailbox:{mailbox_id}"))
            .deduped_on(format!("{KIND}:{folder_id}"))
            .with_payload(serde_json::json!({
                "mailbox_id": mailbox_id,
                "folder_id": folder_id.as_uuid(),
            }));
        tp_db::queue::enqueue(self.ctx.pool(), &job)
            .await
            .map(|_| ())
            .map_err(map_db)
    }

    /// The IMAP credential for this mailbox, opened.
    ///
    /// The same order and the same opener as `mailbox_probe`: an OAuth access
    /// token wins where one is stored, because a mailbox connected through the
    /// consent flow has no password to try. There is deliberately no second way
    /// to read a mailbox credential in this codebase.
    pub(crate) async fn imap_credentials(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        row: &repo::MailboxRow,
    ) -> Result<ImapCredentials, JobError> {
        crate::services::mailbox_oauth::MailboxOAuthService::new(self.ctx.clone())
            .ensure_fresh(conn, row)
            .await
            .map_err(|error| JobError::retryable("oauth_refresh", error.to_string()))?;
        let username = row
            .imap_username
            .clone()
            .unwrap_or_else(|| row.email.clone());

        if let Some((_, token)) = self
            .fetch_credential(conn, workspace, row.id, CredentialPurpose::OauthAccessToken)
            .await?
        {
            return Ok(ImapCredentials::XOAuth2 {
                username,
                access_token: token,
            });
        }
        for purpose in [
            CredentialPurpose::ImapPassword,
            CredentialPurpose::AppPassword,
        ] {
            if let Some((_, password)) = self
                .fetch_credential(conn, workspace, row.id, purpose)
                .await?
            {
                return Ok(ImapCredentials::Password { username, password });
            }
        }
        Err(JobError::permanent(
            "credential_missing",
            "this mailbox has no live IMAP credential stored, so nothing was opened. Reconnect \
             the mailbox; the connection test records which stage fails.",
        ))
    }

    /// Read one credential row and open it.
    async fn fetch_credential(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox_id: MailboxId,
        purpose: CredentialPurpose,
    ) -> Result<Option<(MailboxCredentialId, SecretString)>, JobError> {
        let Some((id, sealed)) = repo::active_credential(conn, workspace, mailbox_id, purpose)
            .await
            .map_err(map_db)?
        else {
            return Ok(None);
        };
        let opened = self.opener.open(workspace, id, &sealed).map_err(|error| {
            // A credential that will not decrypt with this instance's keyring
            // will not decrypt on the next attempt either. Naming it is the
            // point: a retry loop here hides a missing key version.
            JobError::permanent("credential_unavailable", error.to_string())
        })?;
        Ok(Some((id, opened)))
    }
}

// ── payload construction ────────────────────────────────────────────────────

/// The endpoint to dial for this mailbox's IMAP.
///
/// Plaintext IMAP is refused rather than downgraded: an IMAP session in the
/// clear carries the mailbox's entire contents, and the credential, past
/// anyone on the path. `ImapSession::connect` has no plaintext arm for the same
/// reason.
pub(crate) fn imap_endpoint(row: &repo::MailboxRow) -> Result<ImapEndpoint, JobError> {
    let host = row.imap_host.clone().unwrap_or_default();
    if host.is_empty() {
        return Err(JobError::permanent(
            "imap_host_missing",
            "no IMAP host is configured for this mailbox, so nothing was dialled",
        ));
    }
    let security = match row.imap_security.as_deref() {
        Some("none") => {
            return Err(JobError::permanent(
                "plaintext_imap_unsupported",
                "this mailbox is configured for plaintext IMAP; this build will not send a \
                 credential over an unencrypted IMAP session",
            ));
        }
        Some("starttls") => imap::Security::StartTls,
        _ => imap::Security::ImplicitTls,
    };
    Ok(ImapEndpoint {
        host,
        port: u16::try_from(row.imap_port.unwrap_or(993)).unwrap_or(993),
        security,
    })
}

/// Build the `inbox.ingest` payload for one fetched message.
///
/// `delivery_status`, `original_headers` and `content_type` are carried
/// verbatim because the DSN gate needs the codes the remote MTA actually sent —
/// `is_dsn` says a report was present, not what it said, and a bounce cannot be
/// classified from a boolean. `feedback_report` is carried for the same reason
/// and for the other gate: `is_arf` says an abuse report was present, not who
/// complained about what, and a complaint cannot be correlated or suppressed
/// from a boolean either. It is the only field with a size condition on it; see
/// below.
#[allow(
    clippy::too_many_arguments,
    reason = "one flat mapping from a fetched message to the payload it becomes; every argument \
              is a distinct field of the result and grouping them would only move the same list \
              one line up"
)]
#[must_use]
pub fn ingest_payload(
    workspace: WorkspaceId,
    mailbox_id: MailboxId,
    folder: &str,
    uid_validity: u32,
    summary: &HeaderSummary,
    message_id: Option<&str>,
    parsed: &ParsedMessage,
    fallback_received_at: chrono::DateTime<chrono::Utc>,
) -> IngestPayload {
    let headers = preserved_headers(&summary.headers);
    let read = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    let received_at = parsed
        .date
        .as_deref()
        .and_then(|date| chrono::DateTime::parse_from_rfc3339(date).ok())
        .map_or(fallback_received_at, |date| {
            date.with_timezone(&chrono::Utc)
        });

    let message = InboundMessage {
        mailbox_id: Some(mailbox_id),
        received_at: Some(received_at),
        message_id: parsed
            .message_id
            .clone()
            .or_else(|| message_id.map(ToOwned::to_owned)),
        in_reply_to: parsed.in_reply_to.first().cloned(),
        references: parsed.references.clone(),
        provider_message_id: None,
        provider_thread_id: None,
        provider_uid: Some(i64::from(summary.uid)),
        provider_folder: Some(folder.to_owned()),
        uid_validity: Some(i64::from(uid_validity)),
        subject: parsed.subject.clone(),
        from_email: parsed
            .from
            .first()
            .map(|address| address.address.to_lowercase())
            .unwrap_or_default(),
        from_name: parsed.from.first().and_then(|address| address.name.clone()),
        reply_to_email: parsed
            .reply_to
            .first()
            .map(|address| address.address.to_lowercase()),
        to_emails: parsed
            .to
            .iter()
            .map(|address| address.address.to_lowercase())
            .collect(),
        cc_emails: parsed
            .cc
            .iter()
            .map(|address| address.address.to_lowercase())
            .collect(),
        // The raw header wins over the parser's view, and this is not a
        // preference. `mail_parser::Message::return_address` falls back to
        // `Sender`/`From` when `Return-Path:` is empty, so a bounce's `<>` —
        // the null return path, which is *evidence* and one of the signals the
        // DSN gate reads — comes back looking like an ordinary sender address.
        // `InboundMessage::return_path` is documented as verbatim; this is what
        // makes it so.
        return_path: read("Return-Path").or_else(|| parsed.return_path.clone()),
        auto_submitted: parsed
            .auto_submitted
            .clone()
            .or_else(|| read("Auto-Submitted")),
        auto_response_suppress: read("X-Auto-Response-Suppress"),
        precedence: read("Precedence"),
        list_id: parsed.list_id.clone().or_else(|| read("List-Id")),
        text_body: parsed
            .text_body
            .as_deref()
            .map(|body| cap(body, MAX_BODY_BYTES)),
        html_body: parsed
            .html_body
            .as_ref()
            .map(|body| cap(&body.html, MAX_BODY_BYTES)),
        has_attachments: !parsed.attachments.is_empty(),
        is_dsn: parsed.is_dsn(),
        is_arf: parsed.is_arf(),
        headers,
    };

    // The abuse report, bounded. `complaint_ingest::MAX_REPORT_BYTES` is the
    // cap the handler enforces and the reason it gives — a feedback report is a
    // header block, anything past 64 KiB is not one, and parsing an unbounded
    // body handed over by a third party is how a worker becomes a memory
    // incident. The same reasoning applies to putting it in a queue row, so an
    // oversized part is refused here rather than truncated: half a report would
    // parse as a report and correlate on whatever survived the cut.
    let feedback_report = match parsed.feedback_report.as_deref() {
        Some(report) if report.len() > complaint_ingest::MAX_REPORT_BYTES => {
            tracing::warn!(
                bytes = report.len(),
                cap = complaint_ingest::MAX_REPORT_BYTES,
                "a message/feedback-report part is over the cap and is not carried; the message \
                 is ingested normally and no complaint is recorded",
            );
            None
        }
        other => other.map(ToOwned::to_owned),
    };

    IngestPayload {
        workspace_id: workspace,
        message,
        delivery_status: parsed.delivery_status.clone(),
        original_headers: parsed.original_headers.clone(),
        content_type: parsed.content_type.clone(),
        feedback_report,
    }
}

// A UID is unique only in one folder during a single UIDVALIDITY epoch.
fn ingest_key(folder: repo::MailboxFolderId, uid_validity: u32, uid: u32) -> String {
    format!(
        "{}:folder:{folder}:{uid_validity}:{uid}",
        reply_ingest::KIND
    )
}

async fn enqueue_ingest(
    conn: &mut sqlx::PgConnection,
    payload: &IngestPayload,
    folder: repo::MailboxFolderId,
    uid_validity: u32,
    uid: u32,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), JobError> {
    let job = Enqueue::new(reply_ingest::KIND, now)
        .for_workspace(payload.workspace_id)
        .deduped_on(ingest_key(folder, uid_validity, uid))
        .with_payload(
            serde_json::to_value(payload)
                .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?,
        );
    tp_db::queue::enqueue(&mut *conn, &job)
        .await
        .map(|_| ())
        .map_err(map_db)
}

/// The headers worth keeping, unfolded, from a raw header block.
///
/// Only [`PRESERVED_HEADERS`]: the payload is stored, and "keep everything"
/// turns a queue row into a mail archive. Repeated headers keep the **first**
/// occurrence, which for `Received` and `Authentication-Results` is the one
/// added last — closest to us and the least forgeable.
#[must_use]
pub fn preserved_headers(raw: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<(String, String)> = None;

    let commit = |held: Option<(String, String)>, out: &mut BTreeMap<String, String>| {
        if let Some((name, value)) = held
            && let Some(canonical) = PRESERVED_HEADERS
                .iter()
                .find(|wanted| wanted.eq_ignore_ascii_case(&name))
        {
            out.entry((*canonical).to_owned())
                .or_insert_with(|| value.trim().to_owned());
        }
    };

    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = current.as_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        commit(current.take(), &mut out);
        if let Some((name, value)) = line.split_once(':') {
            current = Some((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    commit(current, &mut out);
    out
}

/// Truncate to `max` bytes on a character boundary, saying so.
///
/// A silently truncated body is a body a reader believes is complete.
#[must_use]
pub fn cap(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut out = text.to_owned();
    let boundary = (0..=max.min(out.len()))
        .rev()
        .find(|index| out.is_char_boundary(*index))
        .unwrap_or(0);
    out.truncate(boundary);
    out.push_str("\n[truncated by outhey: the message exceeded the stored body limit]");
    out
}

/// Turn a persistence failure into a queue outcome.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used point-free as `.map_err(map_db)` at a dozen call sites; `map_err` hands the \
              error over by value, so a reference would force a closure at every one"
)]
fn map_db(error: tp_db::DbError) -> JobError {
    if error.is_unavailable() {
        JobError::retryable("database_unavailable", error.to_string())
    } else {
        JobError::retryable("database_error", error.to_string())
    }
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

    fn cursor(uid_validity: u32, last_seen_uid: u32) -> SyncCursor {
        SyncCursor {
            uid_validity,
            last_seen_uid,
        }
    }

    #[test]
    fn the_kind_is_exactly_what_the_supervisor_enqueues() {
        // The defect this module closes: a producer and a consumer that
        // disagree by one character produce no error, just rows nothing claims.
        assert_eq!(KIND, "mailbox.sync");
        assert_eq!(KIND, crate::services::imap::SYNC_JOB_KIND);
        assert_eq!(MailboxSyncHandler.kind(), KIND);
    }

    #[test]
    fn the_handler_enqueues_the_kind_the_ingest_handler_claims() {
        // The other half of the same failure: a sync that enqueued
        // `inbox_ingest` would be a sync that delivers nothing.
        assert_eq!(reply_ingest::KIND, "inbox.ingest");
    }

    #[test]
    fn ingest_deduplicates_only_within_a_folder_and_epoch() {
        let inbox = repo::MailboxFolderId::new();
        let junk = repo::MailboxFolderId::new();
        let key = ingest_key(inbox, 1, 9);
        assert_eq!(key, ingest_key(inbox, 1, 9));
        assert_ne!(key, ingest_key(junk, 1, 9));
        assert_ne!(key, ingest_key(inbox, 2, 9));
        assert_ne!(key, ingest_key(inbox, 1, 10));
    }

    #[test]
    fn an_up_to_date_folder_reads_nothing() {
        let plan = FetchPlan::UpToDate;
        assert_eq!(page_for(&plan, cursor(42, 100), Some(101), 200), None);
    }

    #[test]
    fn an_incremental_page_starts_after_the_watermark_and_is_closed() {
        let plan = FetchPlan::Incremental {
            range: "101:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 100), Some(105), 200).expect("there is work");
        assert_eq!(page.first, 101);
        assert_eq!(page.last, Some(104), "UIDNEXT is one past the highest UID");
        assert_eq!(page.range(), "101:104");
        assert!(page.is_closed());
    }

    #[test]
    fn fifty_thousand_unread_messages_are_not_one_job() {
        // The property: a run against a huge folder transfers a bounded page,
        // whatever the folder holds. A job that cannot finish retries forever
        // and delivers nothing on any attempt.
        let plan = FetchPlan::Incremental {
            range: "1:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 0), Some(50_001), MAX_MESSAGES_PER_RUN)
            .expect("there is work");
        assert_eq!(page.first, 1);
        assert_eq!(page.last, Some(u32::from(u16::try_from(200).unwrap())));
        assert_eq!(
            page.last.unwrap() - page.first + 1,
            MAX_MESSAGES_PER_RUN,
            "the window is exactly one page wide"
        );
        assert!(
            more_after(page, Some(50_001), false),
            "the rest must be left behind *and* claimed by a continuation"
        );
    }

    #[test]
    fn the_last_page_of_a_folder_reports_nothing_further() {
        let plan = FetchPlan::Incremental {
            range: "101:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 100), Some(105), 200).expect("there is work");
        assert!(!more_after(page, Some(105), false));
    }

    #[test]
    fn a_server_without_uidnext_uses_the_open_form_and_caps_on_the_count() {
        // Correct but weaker: an open range bounds what we keep, not what is
        // transferred. It is reserved for the server that left us no choice.
        let plan = FetchPlan::Incremental {
            range: "101:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 100), None, 200).expect("there is work");
        assert_eq!(page.range(), "101:*");
        assert!(!page.is_closed());
        assert!(
            more_after(page, None, true),
            "a truncated open page must schedule its own continuation"
        );
        assert!(!more_after(page, None, false));
    }

    #[test]
    fn a_first_sync_takes_the_recent_tail_rather_than_the_whole_mailbox() {
        let plan = FetchPlan::Initial {
            range: "79500:*".to_owned(),
            limit: 500,
        };
        let page = page_for(&plan, SyncCursor::empty(), Some(80_000), 200).expect("there is work");
        assert_eq!(page.first, 79_500);
        assert_eq!(page.last, Some(79_699));
    }

    #[test]
    fn a_revalidation_page_starts_at_the_bottom_of_the_new_epoch() {
        // Every UID we held belongs to the old epoch. Starting anywhere but 1
        // would skip real mail and report success.
        let plan = FetchPlan::Revalidate {
            uid_validity: 43,
            range: "1:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 40_000), Some(40_100), 200).expect("there is work");
        assert_eq!(page.first, 1);
        assert_eq!(page.last, Some(200));
    }

    #[test]
    fn a_page_never_ends_before_it_starts() {
        // A degenerate UIDNEXT must not produce `105:104`, which some servers
        // answer with an error and others with the whole folder.
        let plan = FetchPlan::Incremental {
            range: "105:*".to_owned(),
        };
        let page = page_for(&plan, cursor(42, 104), Some(1), 200).expect("there is work");
        assert_eq!(page.first, 105);
        assert_eq!(page.last, Some(105));
    }

    #[test]
    fn a_uidvalidity_change_is_a_plan_of_its_own_and_not_an_increment() {
        // The silent-data-loss case: if this ever planned `Incremental`, the
        // run would resume from a watermark that means nothing in the new
        // epoch and skip everything below it without a word.
        let plan = imap::fetch::plan(cursor(42, 40_000), Some(43), Some(40_100));
        assert!(plan.needs_revalidation());
        assert!(!matches!(plan, FetchPlan::Incremental { .. }));
    }

    #[test]
    fn the_preserved_headers_include_the_ones_the_bounce_gate_reads() {
        // `bounce_dsn::our_addresses` and `verp_candidates` read these to tie
        // an asynchronous bounce back to the send that caused it. Dropping one
        // is a bounce that correlates to nothing.
        for wanted in ["Delivered-To", "X-Original-To", "X-Envelope-To"] {
            assert!(
                PRESERVED_HEADERS.contains(&wanted),
                "`{wanted}` must survive into the payload"
            );
        }
    }

    #[test]
    fn headers_are_unfolded_and_matched_case_insensitively() {
        let raw = b"delivered-to: bounces+tok9@acme.com\r\n\
                    Subject: not preserved\r\n\
                    Authentication-Results: mx.acme.com;\r\n\tspf=pass\r\n";
        let headers = preserved_headers(raw);
        assert_eq!(
            headers.get("Delivered-To").map(String::as_str),
            Some("bounces+tok9@acme.com")
        );
        assert_eq!(
            headers.get("Authentication-Results").map(String::as_str),
            Some("mx.acme.com; spf=pass"),
            "a folded header must arrive as one value"
        );
        assert!(
            !headers.contains_key("Subject"),
            "the payload is stored; `keep everything` makes a queue row a mail archive"
        );
    }

    #[test]
    fn a_repeated_header_keeps_the_first_occurrence() {
        let raw = b"Received: from closest\r\nReceived: from furthest\r\n\
                    Return-Path: <bounces@acme.com>\r\nReturn-Path: <other@acme.com>\r\n";
        let headers = preserved_headers(raw);
        assert_eq!(
            headers.get("Return-Path").map(String::as_str),
            Some("<bounces@acme.com>")
        );
    }

    #[test]
    fn a_body_over_the_cap_is_truncated_visibly_and_on_a_boundary() {
        let body = "é".repeat(1_000);
        let capped = cap(&body, 101);
        assert!(capped.len() <= 101 + 80);
        assert!(
            capped.contains("truncated by outhey"),
            "a silently truncated body is a body a reader believes is complete"
        );
        // Still valid UTF-8, which a naive `truncate(101)` on a two-byte
        // character would have panicked on.
        assert!(capped.starts_with('é'));
    }

    #[test]
    fn a_body_under_the_cap_is_untouched() {
        assert_eq!(cap("hello", MAX_BODY_BYTES), "hello");
    }

    #[test]
    fn the_page_size_and_the_backfill_window_are_bounded() {
        const {
            assert!(MAX_MESSAGES_PER_RUN > 0 && MAX_MESSAGES_PER_RUN <= 1_000);
        }
        const {
            assert!(BACKFILL_WINDOW_DAYS > 0 && BACKFILL_WINDOW_DAYS <= 90);
        }
    }

    #[test]
    fn a_malformed_payload_is_a_named_permanent_error_rather_than_a_panic() {
        let job = JobEnvelope {
            id: tp_domain::ids::JobId::new(),
            kind: KIND.to_owned(),
            workspace_id: Some(WorkspaceId::new()),
            payload: serde_json::json!({ "nothing": "useful" }),
            attempt: 1,
        };
        let error = SyncPayload::from_envelope(&job).expect_err("this payload is wrong");
        assert!(error.to_string().contains("mailbox.sync"));
    }
}
