//! The IMAP IDLE supervisor and its polling fallback.
//!
//! # The constraint that shapes the whole file
//!
//! **A watcher holds zero database connections while it is idle.** IDLE is a
//! command that blocks for up to twenty-nine minutes. A supervisor that held a
//! pooled connection for the duration of each one would exhaust a default pool
//! at roughly twenty mailboxes — which is a *small* estate for this product,
//! and the failure would present as "the whole app stopped responding" rather
//! than as anything to do with IMAP.
//!
//! So the design is:
//!
//! 1. Take a connection, claim leases for as many folders as this process has
//!    watcher slots for, **release the connection**.
//! 2. Each watcher owns exactly one socket and nothing else. It selects on the
//!    socket, on its renewal timer and on the shutdown token.
//! 3. When something arrives, the watcher takes a connection for the length of
//!    one `INSERT` into the job queue and releases it again. The queue does the
//!    work; the watcher goes back to the socket.
//! 4. A lease is renewed on a timer, again as one short `UPDATE`.
//!
//! The accounting for all of that is [`LeaseBook`], which is pure and testable
//! without a database, a socket or a clock.

use std::collections::BTreeMap;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::mailbox as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::error::DomainError;
use tp_domain::ids::{MailboxId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::JobEnvelope;

/// How long a claimed IDLE lease is granted for.
///
/// Longer than [`RENEW_EVERY`] by enough that one missed renewal — a slow
/// query, a scheduler hiccup — does not hand the folder to another worker
/// while this one is still watching it.
pub const LEASE_DURATION: Duration = Duration::minutes(10);

/// How often a watcher renews its lease.
pub const RENEW_EVERY: Duration = Duration::minutes(3);

/// How long an IDLE command runs before being refreshed.
///
/// RFC 2177 requires a client to re-issue at least every 29 minutes; many
/// middleboxes drop an idle connection well before that.
pub const IDLE_REFRESH: StdDuration = StdDuration::from_mins(28);

/// The poll interval used when a server does not advertise IDLE.
///
/// Reported to the operator as a warning on the connection test, because it is
/// the difference between a reply appearing in seconds and appearing in a
/// minute — and that is a real difference to somebody triaging replies.
pub const POLL_INTERVAL: StdDuration = StdDuration::from_mins(1);

/// The job kind a watcher enqueues when a folder changes.
///
/// The watcher does **no** parsing, no fetching and no writing beyond this: it
/// owns a socket and hands work to the queue, which is what keeps the number of
/// connections bounded by the worker pool rather than by the estate size.
pub const SYNC_JOB_KIND: &str = "mailbox.sync";

/// One folder this process is watching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// The folder.
    pub folder_id: repo::MailboxFolderId,
    /// Its mailbox.
    pub mailbox_id: MailboxId,
    /// Its workspace, carried so the enqueue is correctly scoped without a
    /// second query.
    pub workspace_id: WorkspaceId,
    /// When this lease must be renewed by.
    pub renew_at: DateTime<Utc>,
    /// When it lapses if it is not.
    pub expires_at: DateTime<Utc>,
}

/// What the supervisor is holding right now.
///
/// Pure: no pool, no socket, no clock of its own. Every decision the supervisor
/// makes about *which* folders to claim, renew or release is made here and can
/// be tested with three lines and a `TestClock`.
#[derive(Debug, Clone)]
pub struct LeaseBook {
    held: BTreeMap<uuid::Uuid, Watched>,
    capacity: usize,
}

impl LeaseBook {
    /// A book with room for `capacity` concurrent watchers.
    ///
    /// The ceiling is per process and comes from `TP_IMAP_IDLE_MAX_CONNECTIONS`.
    /// It exists because each watcher is a socket and a task, and an estate of
    /// two hundred mailboxes must not become two hundred sockets on one box.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            held: BTreeMap::new(),
            capacity,
        }
    }

    /// How many more folders this process may watch.
    #[must_use]
    pub fn free_slots(&self) -> usize {
        self.capacity.saturating_sub(self.held.len())
    }

    /// How many are being watched.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Is nothing being watched?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Record a claim. Refused when there is no slot, so the ceiling cannot be
    /// exceeded by a race between two claim rounds.
    pub fn insert(&mut self, watched: Watched) -> bool {
        if self.held.contains_key(&watched.folder_id.as_uuid()) {
            return true;
        }
        if self.free_slots() == 0 {
            return false;
        }
        self.held.insert(watched.folder_id.as_uuid(), watched);
        true
    }

    /// Stop watching a folder.
    pub fn remove(&mut self, folder: repo::MailboxFolderId) -> Option<Watched> {
        self.held.remove(&folder.as_uuid())
    }

    /// Everything being watched.
    #[must_use]
    pub fn watched(&self) -> Vec<&Watched> {
        self.held.values().collect()
    }

    /// The leases due for renewal at `now`.
    #[must_use]
    pub fn due_for_renewal(&self, now: DateTime<Utc>) -> Vec<Watched> {
        self.held
            .values()
            .filter(|watched| watched.renew_at <= now)
            .cloned()
            .collect()
    }

    /// The leases that have already lapsed.
    ///
    /// A lapsed lease means another worker may have taken the folder, so this
    /// process must stop watching it rather than keep a socket open against a
    /// mailbox somebody else is now responsible for.
    #[must_use]
    pub fn expired(&self, now: DateTime<Utc>) -> Vec<Watched> {
        self.held
            .values()
            .filter(|watched| watched.expires_at <= now)
            .cloned()
            .collect()
    }

    /// Record a successful renewal.
    pub fn renewed(&mut self, folder: repo::MailboxFolderId, now: DateTime<Utc>) {
        if let Some(watched) = self.held.get_mut(&folder.as_uuid()) {
            watched.renew_at = now + RENEW_EVERY;
            watched.expires_at = now + LEASE_DURATION;
        }
    }
}

/// The supervisor.
///
/// Constructed once per worker process. Cheap to clone; the book lives behind
/// the run loop rather than in the struct, so cloning it never duplicates
/// leases.
#[derive(Debug, Clone)]
pub struct IdleSupervisor {
    ctx: AppCtx,
    worker_id: uuid::Uuid,
    capacity: usize,
}

impl IdleSupervisor {
    /// Build a supervisor for this process.
    #[must_use]
    pub fn new(ctx: AppCtx, worker_id: uuid::Uuid) -> Self {
        let capacity = usize::try_from(ctx.config().worker.imap_idle_max_connections)
            .unwrap_or(16)
            .max(1);
        Self {
            ctx,
            worker_id,
            capacity,
        }
    }

    /// Override the per-process watcher ceiling.
    #[must_use]
    pub const fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Is IDLE watching enabled on this instance at all?
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.ctx.config().worker.imap_idle_enabled
    }

    /// One pass of the supervisor loop.
    ///
    /// Deliberately *one pass* rather than an infinite loop, so the caller owns
    /// the cadence and the shutdown select, and so this is callable from a test
    /// without a runtime that never ends.
    ///
    /// Every database interaction here is one short statement on a connection
    /// that is acquired and released inside the call. Nothing is held across an
    /// `await` on a socket.
    pub async fn tick(&self, book: &mut LeaseBook) -> Result<TickReport, DomainError> {
        let now = self.ctx.now();
        let mut report = TickReport::default();

        // 1. Drop anything whose lease lapsed. Another worker may own it now.
        for lapsed in book.expired(now) {
            book.remove(lapsed.folder_id);
            report.dropped = report.dropped.saturating_add(1);
        }

        // 2. Renew what is due. One UPDATE each, no transaction.
        let due = book.due_for_renewal(now);
        if !due.is_empty() {
            let scope = WorkspaceScope::system();
            let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
            for watched in due {
                let renewed = repo::claim_idle_lease(
                    &mut conn,
                    watched.folder_id,
                    self.worker_id,
                    now + LEASE_DURATION,
                    now,
                )
                .await
                .map_err(map_db)?;
                if renewed {
                    book.renewed(watched.folder_id, now);
                    report.renewed = report.renewed.saturating_add(1);
                } else {
                    // Somebody else holds it. Stop watching rather than keeping
                    // a socket open against a mailbox we are not responsible for.
                    book.remove(watched.folder_id);
                    report.lost = report.lost.saturating_add(1);
                }
            }
            drop(conn);
        }

        // 3. Claim up to the free slots. The connection is released before any
        //    watcher is started.
        let slots = book.free_slots();
        if slots > 0 {
            let scope = WorkspaceScope::system();
            let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
            let candidates = repo::due_for_idle(&mut conn, now, i64::try_from(slots).unwrap_or(1))
                .await
                .map_err(map_db)?;
            for folder in candidates {
                if book.free_slots() == 0 {
                    break;
                }
                let claimed = repo::claim_idle_lease(
                    &mut conn,
                    folder.id,
                    self.worker_id,
                    now + LEASE_DURATION,
                    now,
                )
                .await
                .map_err(map_db)?;
                if claimed {
                    let inserted = book.insert(Watched {
                        folder_id: folder.id,
                        mailbox_id: folder.mailbox_id,
                        workspace_id: folder.workspace_id,
                        renew_at: now + RENEW_EVERY,
                        expires_at: now + LEASE_DURATION,
                    });
                    if inserted {
                        report.claimed = report.claimed.saturating_add(1);
                    } else {
                        // The book refused: give the lease straight back rather
                        // than holding one nobody is watching.
                        let _ =
                            repo::release_idle_lease(&mut conn, folder.id, self.worker_id).await;
                    }
                }
            }
            drop(conn);
        }

        report.watching = book.len();
        Ok(report)
    }

    /// Hand a folder's change to the queue.
    ///
    /// The whole of a watcher's database interaction on an event: one enqueue,
    /// on a connection held for the length of that statement. The watcher does
    /// no fetching itself, because a fetch is unbounded work and a watcher that
    /// does unbounded work is a watcher that is not watching.
    pub async fn dispatch(&self, watched: &Watched) -> Result<(), DomainError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(watched.workspace_id);
        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        tp_db::queue::enqueue(
            &mut *conn,
            &tp_db::queue::Enqueue::new(SYNC_JOB_KIND, now)
                .for_workspace(watched.workspace_id)
                // One sync per mailbox at a time, fleet-wide: two concurrent
                // syncs of one folder race on the UID cursor.
                .locked_on(format!("mailbox:{}", watched.mailbox_id))
                // Collapse a burst of IDLE notifications into one queued job.
                .deduped_on(format!("mailbox.sync:{}", watched.folder_id))
                .with_payload(serde_json::json!({
                    "mailbox_id": watched.mailbox_id,
                    "folder_id": watched.folder_id.as_uuid(),
                })),
        )
        .await
        .map_err(map_db)?;
        Ok(())
    }

    /// Release every lease this process holds.
    ///
    /// Called on shutdown so another worker picks the folders up immediately
    /// rather than after the lease expires.
    pub async fn release_all(&self, book: &mut LeaseBook) -> Result<usize, DomainError> {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        let mut released = 0_usize;
        for watched in book.watched().into_iter().cloned().collect::<Vec<_>>() {
            if repo::release_idle_lease(&mut conn, watched.folder_id, self.worker_id)
                .await
                .map_err(map_db)?
            {
                released = released.saturating_add(1);
            }
            book.remove(watched.folder_id);
        }
        Ok(released)
    }

    /// The interval a folder should be polled at, given what its server offers.
    ///
    /// Stated rather than hidden: an operator whose provider does not advertise
    /// IDLE should know that reply detection polls, and how often.
    #[must_use]
    pub const fn interval_for(idle_supported: bool) -> StdDuration {
        if idle_supported {
            IDLE_REFRESH
        } else {
            POLL_INTERVAL
        }
    }
}

/// What one supervisor pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct TickReport {
    /// Leases newly taken.
    pub claimed: usize,
    /// Leases renewed.
    pub renewed: usize,
    /// Leases another worker took from us.
    pub lost: usize,
    /// Leases that lapsed before we renewed them.
    pub dropped: usize,
    /// Folders being watched after this pass.
    pub watching: usize,
}

/// The payload a `mailbox.sync` job carries.
///
/// Identifiers only. A payload is a snapshot and a snapshot goes stale between
/// the notification and the worker picking it up.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncPayload {
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// The folder that changed.
    pub folder_id: uuid::Uuid,
}

impl SyncPayload {
    /// Read the payload off a claimed job.
    pub fn from_envelope(job: &JobEnvelope) -> Result<Self, DomainError> {
        serde_json::from_value(job.payload.clone()).map_err(|error| {
            DomainError::whole_request("bad_payload", format!("mailbox.sync: {error}"))
        })
    }
}

/// Turn a persistence failure into a domain error without leaking SQL.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used directly as a `map_err` combinator, which hands the error over by value"
)]
fn map_db(error: tp_db::DbError) -> DomainError {
    DomainError::whole_request("storage_failed", error.to_string())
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

    fn watched(now: DateTime<Utc>) -> Watched {
        Watched {
            folder_id: repo::MailboxFolderId::new(),
            mailbox_id: MailboxId::new(),
            workspace_id: WorkspaceId::new(),
            renew_at: now + RENEW_EVERY,
            expires_at: now + LEASE_DURATION,
        }
    }

    #[test]
    fn the_watcher_ceiling_is_enforced_so_an_estate_cannot_exhaust_the_pool() {
        // The failure this prevents: one held connection per watched mailbox,
        // which exhausts a default pool at about twenty mailboxes and presents
        // as "the whole app stopped responding".
        let now = Utc::now();
        let mut book = LeaseBook::new(2);
        assert!(book.insert(watched(now)));
        assert!(book.insert(watched(now)));
        assert!(
            !book.insert(watched(now)),
            "the third claim must be refused, not queued"
        );
        assert_eq!(book.len(), 2);
        assert_eq!(book.free_slots(), 0);
    }

    #[test]
    fn a_fresh_book_is_empty_and_has_every_slot() {
        let book = LeaseBook::new(4);
        assert!(book.is_empty());
        assert_eq!(book.free_slots(), 4);
        assert!(book.watched().is_empty());
    }

    #[test]
    fn claiming_the_same_folder_twice_is_idempotent_rather_than_consuming_a_slot() {
        let now = Utc::now();
        let mut book = LeaseBook::new(2);
        let one = watched(now);
        assert!(book.insert(one.clone()));
        assert!(book.insert(one));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn renewal_is_due_before_the_lease_expires_with_room_for_one_miss() {
        // If renewal were due at expiry, one slow query would hand the folder
        // to another worker while this one is still watching it.
        assert!(RENEW_EVERY < LEASE_DURATION);
        assert!(
            RENEW_EVERY * 2 < LEASE_DURATION,
            "there must be room for a missed renewal"
        );
    }

    #[test]
    fn nothing_is_due_for_renewal_immediately_after_a_claim() {
        let now = Utc::now();
        let mut book = LeaseBook::new(4);
        book.insert(watched(now));
        assert!(book.due_for_renewal(now).is_empty());
        assert!(book.expired(now).is_empty());
    }

    #[test]
    fn a_lease_becomes_due_and_then_expires() {
        let now = Utc::now();
        let mut book = LeaseBook::new(4);
        let one = watched(now);
        book.insert(one.clone());

        let after_renew = now + RENEW_EVERY;
        assert_eq!(book.due_for_renewal(after_renew).len(), 1);
        assert!(book.expired(after_renew).is_empty());

        let after_expiry = now + LEASE_DURATION;
        assert_eq!(book.expired(after_expiry).len(), 1);
    }

    #[test]
    fn renewing_pushes_both_deadlines_forward() {
        let now = Utc::now();
        let mut book = LeaseBook::new(4);
        let one = watched(now);
        book.insert(one.clone());

        let later = now + RENEW_EVERY;
        book.renewed(one.folder_id, later);
        assert!(book.due_for_renewal(later).is_empty());
        assert!(
            book.expired(later + LEASE_DURATION - Duration::seconds(1))
                .is_empty()
        );
    }

    #[test]
    fn removing_frees_a_slot() {
        let now = Utc::now();
        let mut book = LeaseBook::new(1);
        let one = watched(now);
        book.insert(one.clone());
        assert_eq!(book.free_slots(), 0);
        assert!(book.remove(one.folder_id).is_some());
        assert_eq!(book.free_slots(), 1);
        assert!(book.remove(one.folder_id).is_none());
    }

    #[test]
    fn a_server_without_idle_polls_on_the_stated_interval() {
        assert_eq!(IdleSupervisor::interval_for(true), IDLE_REFRESH);
        assert_eq!(IdleSupervisor::interval_for(false), POLL_INTERVAL);
        assert!(
            IDLE_REFRESH < StdDuration::from_mins(29),
            "RFC 2177 requires re-issuing at least every 29 minutes"
        );
    }

    #[test]
    fn the_sync_payload_carries_identifiers_only() {
        let payload = SyncPayload {
            mailbox_id: MailboxId::new(),
            folder_id: uuid::Uuid::now_v7(),
        };
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(
            json.as_object().map(serde_json::Map::len),
            Some(2),
            "a payload is a snapshot and a snapshot goes stale"
        );
        let round_tripped: SyncPayload = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped, payload);
    }

    #[test]
    fn a_malformed_payload_is_a_named_error_rather_than_a_panic() {
        let job = JobEnvelope {
            id: tp_domain::ids::JobId::new(),
            kind: SYNC_JOB_KIND.to_owned(),
            workspace_id: None,
            payload: serde_json::json!({ "nothing": "useful" }),
            attempt: 1,
        };
        let error = SyncPayload::from_envelope(&job).expect_err("this payload is wrong");
        assert!(error.to_string().contains("mailbox.sync"));
    }
}
