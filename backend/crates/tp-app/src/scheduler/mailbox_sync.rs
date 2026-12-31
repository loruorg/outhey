//! The `mailbox_sync` scheduler tick — the producer that makes inbound mail
//! actually arrive.
//!
//! # The gap this closes
//!
//! [`crate::services::imap`] defines the `mailbox.sync` job kind and
//! [`IdleSupervisor::dispatch`](crate::services::imap::IdleSupervisor::dispatch)
//! knows how to enqueue one. **Nothing in this workspace constructs an
//! `IdleSupervisor`.** The IDLE path is written and dormant: no watcher task is
//! started anywhere, so `dispatch` is never called, so no `mailbox.sync` job is
//! ever queued, so nothing fetches a message, so the reply pipeline — ingest,
//! the DSN gate, complaint handling, threading, classification, the reply agent
//! — has no input at all. The product could send and could not receive, and no
//! error anywhere said so.
//!
//! This tick is the **correctness floor**: on a fixed interval it sweeps every
//! folder that is due a poll and queues one `mailbox.sync` per folder. It needs
//! no socket, no long-lived task and no IDLE support from the server, so it
//! works on every provider and on an instance where IDLE is switched off.
//!
//! # This is not a second mechanism beside IDLE
//!
//! When the IDLE supervisor is eventually driven, it becomes the *low-latency*
//! path and this stays the floor. The two cannot double-fetch: [`sync_job`]
//! builds byte-for-byte the same `Enqueue` that `dispatch` does — same kind,
//! same `lock_key` (`mailbox:<uuid>`, so two syncs of one mailbox never race on
//! the UID cursor), same `dedupe_key` (`mailbox.sync:<folder uuid>`, so a burst
//! from either producer collapses onto one queued job) and the same
//! identifiers-only payload. A job queued by IDLE absorbs this tick's enqueue
//! and vice versa. That coupling is asserted in this module's tests against the
//! constants in `services::imap`, so a change to one side is a failing test
//! rather than a duplicate fetch.
//!
//! # Why the sweep claims by moving `next_sync_at`
//!
//! The dedupe key only collapses enqueues while a job is *queued*. Once the
//! handler finishes, an unmoved `next_sync_at` would make the folder due again
//! on the very next scan, and the tick would spin. So the sweep is a single
//! `UPDATE … RETURNING` that pushes `next_sync_at` forward on exactly the rows
//! it claims. A folder whose handler crashes is therefore retried on the next
//! interval instead of hammered, and a successful handler overwrites the cursor
//! itself through [`tp_db::repo::mailbox::advance_folder_cursor`].
//!
//! # Why the tick enqueues instead of fetching
//!
//! The same reason the campaign planner does. The tick holds one session
//! advisory lock for its whole run, so a slow mailbox would block every other
//! mailbox behind it; and a tick's failure is recorded per *tick*, so one
//! broken IMAP account would mark the whole sweep failed and hide every other
//! mailbox's progress. One job per folder gives each folder its own lease, its
//! own retry budget and its own `job.last_error`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tp_db::WorkspaceScope;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_db::repo::mailbox::MailboxFolderId;
use tp_domain::ids::{MailboxId, WorkspaceId};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::imap::{POLL_INTERVAL, SYNC_JOB_KIND};

/// The `scheduler_tick.name` this tick serves.
///
/// Seeded by `0184_mailbox_sync_tick.sql` (objid 16, every 60 s) rather than by
/// `0061`, because migrations are forward-only and 0061 has shipped. The name
/// is asserted in both directions in `backend/src/cli/worker.rs`.
pub const TICK_NAME: &str = "mailbox_sync";

/// Folders visited per tick.
///
/// The sweep is a single indexed `UPDATE … RETURNING` over
/// `mailbox_folder (next_sync_at)` and every enqueue collapses onto a job
/// already queued for that folder, so this bounds the batch rather than the
/// work. An estate larger than this comes round on the next tick a minute
/// later and never falls behind silently, because [`SyncPlanReport::more_to_come`]
/// says so.
pub const FOLDERS_PER_TICK: i64 = 1_000;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep and separate from [`FOLDERS_PER_TICK`] because the
/// workspace scan is one indexed query and the per-workspace claim is not.
///
/// The ceiling this replaces was already derived from the shared one, so the
/// number does not change; the page now starts where the last tick stopped
/// rather than at the oldest workspace on the instance. Before that, no folder
/// past the five-thousandth workspace was ever claimed, so no reply, bounce or
/// complaint from those tenants ever reached the instance.
pub const SWEEP: tp_db::repo::sweep::SweepName = "mailbox_sync";

/// The roles that can carry an inbound message.
///
/// `inbox` and `junk` only, matching
/// [`tp_db::repo::mailbox::due_for_idle`]: a reply that was filed as spam is
/// still a reply, and every other role is our own outbound copy or a folder no
/// recipient writes to.
pub const SYNCED_ROLES: &[&str] = &["inbox", "junk"];

/// The claim statement, named so its predicate is assertable without a
/// database.
///
/// One statement: it selects the due rows and moves their cursor in the same
/// breath. `for update … skip locked` inside the subquery means two schedulers
/// racing — which the advisory lock already prevents, but which a future
/// deployment change could reintroduce — split the batch instead of both
/// claiming the same rows.
///
/// The predicate deliberately mirrors [`tp_db::repo::mailbox::due_for_idle`]
/// minus its IDLE-specific clauses: the mailbox must be live and active, the
/// folder must be one a message can arrive in, and a folder an operator paused
/// stays paused. It does **not** exclude folders under a live IDLE lease — the
/// shared dedupe key makes that harmless, and excluding them would mean a
/// watcher that has silently stopped notifying takes its folder off the floor
/// with it.
///
/// # Why it is scoped to one workspace
///
/// `$4` is the workspace, and the statement runs once per workspace under
/// [`WorkspaceScope::system_for`]. It used to be a single instance-wide sweep
/// under a bare [`WorkspaceScope::system`], which read **zero rows** as
/// `outhey_app`: `mailbox_folder_tenant` and `mailbox_tenant` are both plain
/// `workspace_id = tp_current_workspace()`, and that scope leaves
/// `app.workspace_id` empty, so the comparison is `null` for every row. Nothing
/// failed — the tick claimed nothing, queued nothing, and reported success,
/// and inbound mail stopped. Only the shipped deployment's `rolbypassrls`
/// superuser ever made it work.
///
/// The predicate is otherwise byte-for-byte what it was, so a folder that was
/// claimed before is claimed now.
const CLAIM_SQL: &str = "update mailbox_folder \
        set next_sync_at = $2, updated_at = now() \
      where id in ( \
            select f.id from mailbox_folder f \
              join mailbox m on m.id = f.mailbox_id \
             where f.workspace_id = $4 \
               and m.deleted_at is null \
               and m.status = 'active' \
               and f.role in ('inbox', 'junk') \
               and f.sync_state <> 'paused' \
               and f.next_sync_at <= $1 \
             order by f.next_sync_at \
             limit $3 \
             for update of f skip locked \
      ) \
  returning id, workspace_id, mailbox_id";

/// [`POLL_INTERVAL`] as a chrono span, for cursor arithmetic.
///
/// Falls back to the documented sixty seconds rather than panicking on a
/// conversion that cannot fail for a constant this size.
fn poll_span() -> chrono::Duration {
    chrono::Duration::try_seconds(i64::try_from(POLL_INTERVAL.as_secs()).unwrap_or(60))
        .unwrap_or_else(|| chrono::Duration::seconds(60))
}

/// What one sweep did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct SyncPlanReport {
    /// Folders claimed this pass.
    pub folders: usize,
    /// Jobs that landed as new rows.
    pub enqueued: usize,
    /// Enqueues absorbed by a `mailbox.sync` already queued for that folder.
    ///
    /// A high number is the system working: either the workers have not drained
    /// the last sweep yet, or an IDLE watcher got there first.
    pub collapsed: usize,
    /// Whether the sweep hit its per-tick ceiling.
    /// Whether this pass left work for the next tick — either the estate is
    /// larger than one page, or the folder budget cut the page short.
    ///
    /// Renamed from `truncated`: with the cursor in `workspace_sweep_cursor`
    /// nothing is dropped, so "truncated" was the wrong word for it.
    pub more_to_come: bool,
}

/// The `mailbox.sync` job for one folder.
///
/// Split out from [`plan`] so the queue contract — kind, tenancy, lock key,
/// dedupe key, payload — is assertable without a database, and so it can be
/// compared against the IDLE path's enqueue in a test rather than by reading
/// two files side by side.
#[must_use]
pub fn sync_job(
    workspace: WorkspaceId,
    mailbox: MailboxId,
    folder: MailboxFolderId,
    now: DateTime<Utc>,
) -> Enqueue {
    Enqueue::new(SYNC_JOB_KIND, now)
        .for_workspace(workspace)
        // One sync per mailbox at a time, fleet-wide: two concurrent syncs of
        // one folder race on the UID cursor.
        .locked_on(format!("mailbox:{mailbox}"))
        // Collapse this sweep, the next one, and any IDLE notification, onto
        // one queued job.
        .deduped_on(format!("{SYNC_JOB_KIND}:{folder}"))
        .with_payload(serde_json::json!({
            "mailbox_id": mailbox,
            "folder_id": folder.as_uuid(),
        }))
}

/// Claim every folder that is due a poll and queue its sync.
///
/// # Errors
///
/// Any database failure. A partial pass is not rolled back: a folder whose sync
/// was already enqueued does not need it un-enqueued, and the dedupe key makes
/// the next pass idempotent.
pub async fn plan(ctx: &AppCtx) -> Result<SyncPlanReport, TickError> {
    let now = ctx.now();
    let next_sync_at = now + poll_span();
    let scope = WorkspaceScope::system();

    // ── 1. The one table a bare system scope can read. ──────────────────────
    let mut conn = scope.acquire(ctx.pool()).await?;
    let page = tp_db::repo::sweep::next_page(&mut conn, SWEEP).await?;
    drop(conn);

    let mut report = SyncPlanReport {
        more_to_come: page.more_to_come(),
        ..SyncPlanReport::default()
    };

    // ── 2. Descend into each one, where the tenant policy admits the rows. ──
    //
    // The budget is spent in workspace-id order, which is the one thing this
    // loses against the old instance-wide `order by f.next_sync_at`: a
    // workspace with more due folders than the whole tick can take is served
    // before the ones after it. It does not starve them, because the claim
    // moves `next_sync_at` forward on every row it takes, so those folders are
    // not due again until the interval has passed and the budget flows on. An
    // instance permanently at the ceiling is reported through `more_to_come`.
    let mut due: Vec<(MailboxFolderId, WorkspaceId, MailboxId)> = Vec::new();
    // The cursor may only advance through the contiguous run of workspaces read
    // in full: once the folder budget cuts one short, the next tick has to come
    // back to it rather than step over it.
    let mut last_completed = None;
    let mut cut_short = false;
    for &workspace in page.workspaces() {
        let budget = FOLDERS_PER_TICK.saturating_sub(i64::try_from(due.len()).unwrap_or(i64::MAX));
        if budget <= 0 {
            report.more_to_come = true;
            break;
        }
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(ctx.pool()).await?;
        let claimed = claim_due_folders(&mut conn, workspace, now, next_sync_at, budget).await?;
        drop(conn);

        // A full page means this workspace may have more due folders than this
        // pass can take. Recorded now rather than on the next iteration, which
        // never comes when this is the last workspace.
        if i64::try_from(claimed.len()).unwrap_or(i64::MAX) >= budget {
            report.more_to_come = true;
            cut_short = true;
        }
        due.extend(claimed);
        if !cut_short {
            last_completed = Some(workspace);
        }
    }

    report.folders = due.len();
    if due.is_empty() {
        // The cursor moves on an empty page too: most workspaces have no folder
        // due on most ticks, and a cursor that only advanced when it found one
        // would never leave the first page.
        let mut conn = scope.acquire(ctx.pool()).await?;
        page.commit_through(&mut conn, last_completed).await?;
        return Ok(report);
    }

    let jobs: Vec<Enqueue> = due
        .into_iter()
        .map(|(folder, workspace, mailbox)| sync_job(workspace, mailbox, folder, now))
        .collect();

    let mut conn = scope.acquire(ctx.pool()).await?;
    let queued = enqueue_many(&mut *conn, &jobs).await?;
    report.enqueued = queued.iter().filter(|row| row.inserted).count();
    report.collapsed = queued.len().saturating_sub(report.enqueued);

    // Best-effort wakeup so a reply is fetched within a second of the sweep
    // rather than at the worker's next poll. `wake` swallows its own failures.
    if report.enqueued > 0 {
        let _ = tp_db::queue::notify::wake(&mut *conn, SYNC_JOB_KIND, true, now, now).await;
    }
    // After the enqueue: a failure to queue means these folders were claimed
    // but nothing will fetch them, and the next tick must return to them.
    page.commit_through(&mut conn, last_completed).await?;
    drop(conn);

    Ok(report)
}

/// Take one workspace's due folders, moving their cursor forward as they are
/// taken.
///
/// See [`CLAIM_SQL`] for the statement and why its predicate is what it is.
/// Not cross-tenant: `conn` carries [`WorkspaceScope::system_for`] and the
/// statement names `workspace` in its own predicate, so the tenant policy and
/// the SQL agree on the boundary rather than one of them carrying it alone.
async fn claim_due_folders(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    next_sync_at: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<(MailboxFolderId, WorkspaceId, MailboxId)>, TickError> {
    let rows = sqlx::query_as::<_, (MailboxFolderId, WorkspaceId, MailboxId)>(CLAIM_SQL)
        .bind(now)
        .bind(next_sync_at)
        .bind(limit.clamp(1, 10_000))
        .bind(workspace.as_uuid())
        .fetch_all(conn)
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    Ok(rows)
}

/// The `mailbox_sync` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct MailboxSyncTick;

#[async_trait]
impl TickHandler for MailboxSyncTick {
    fn name(&self) -> &'static str {
        TICK_NAME
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = plan(ctx).await?;
        if report.more_to_come {
            // Not an error, and now literally true: the next tick picks up
            // where this one stopped, because `workspace_sweep_cursor` records
            // where that was. Still worth reading — an instance permanently at
            // the ceiling is polling mailboxes on a delay nobody asked for.
            tracing::info!(
                folders = report.folders,
                ceiling = FOLDERS_PER_TICK,
                "the mailbox sync sweep left work for the next tick"
            );
        }
        tracing::debug!(
            folders = report.folders,
            enqueued = report.enqueued,
            collapsed = report.collapsed,
            "mailbox sync sweep finished"
        );
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The tick, ready to register.
#[must_use]
pub fn tick() -> Arc<dyn TickHandler> {
    Arc::new(MailboxSyncTick)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn job() -> Enqueue {
        sync_job(
            WorkspaceId::new(),
            MailboxId::new(),
            MailboxFolderId::new(),
            Utc::now(),
        )
    }

    #[test]
    fn the_tick_name_is_stable() {
        assert_eq!(MailboxSyncTick.name(), TICK_NAME);
        assert_eq!(TICK_NAME, "mailbox_sync");
    }

    #[test]
    fn the_tick_is_seeded_in_a_migration_or_it_is_never_due() {
        // A handler whose name has no `scheduler_tick` row is never selected by
        // the scheduler, and the scheduler never says so because it never sees
        // it at all. 0061 has shipped and migrations are forward-only, so the
        // row lives in its own migration.
        let seeded = include_str!("../../../../migrations/0184_mailbox_sync_tick.sql");
        assert!(
            seeded.contains(&format!("('{TICK_NAME}'")),
            "{TICK_NAME} is not seeded in scheduler_tick"
        );
    }

    #[test]
    fn the_enqueued_kind_is_the_one_the_watcher_and_the_handler_agree_on() {
        // Not the literal string: if `services::imap` renames the kind, this
        // tick must move with it or it queues rows nothing claims.
        assert_eq!(job().kind, SYNC_JOB_KIND);
        assert_eq!(SYNC_JOB_KIND, "mailbox.sync");
    }

    #[test]
    fn the_lock_key_is_per_mailbox_so_two_syncs_never_race_on_the_uid_cursor() {
        let mailbox = MailboxId::new();
        let one = sync_job(
            WorkspaceId::new(),
            mailbox,
            MailboxFolderId::new(),
            Utc::now(),
        );
        let two = sync_job(
            WorkspaceId::new(),
            mailbox,
            MailboxFolderId::new(),
            Utc::now(),
        );
        assert_eq!(one.lock_key, Some(format!("mailbox:{mailbox}")));
        assert_eq!(
            one.lock_key, two.lock_key,
            "two folders of one mailbox must serialise against each other"
        );
    }

    #[test]
    fn the_dedupe_key_is_the_idle_paths_key_so_the_two_producers_collapse() {
        // This is the assertion that keeps this tick a floor under IDLE rather
        // than a second mechanism beside it. `IdleSupervisor::dispatch` builds
        // `format!("mailbox.sync:{}", watched.folder_id)`; a divergence here
        // means one IMAP folder fetched twice at once.
        let folder = MailboxFolderId::new();
        let queued = sync_job(WorkspaceId::new(), MailboxId::new(), folder, Utc::now());
        assert_eq!(queued.dedupe_key, Some(format!("mailbox.sync:{folder}")));
    }

    #[test]
    fn the_payload_carries_identifiers_only_and_parses_as_the_handlers_payload() {
        use crate::jobs::registry::JobEnvelope;
        use crate::services::imap::SyncPayload;

        let folder = MailboxFolderId::new();
        let mailbox = MailboxId::new();
        let queued = sync_job(WorkspaceId::new(), mailbox, folder, Utc::now());
        assert_eq!(
            queued.payload.as_object().map(serde_json::Map::len),
            Some(2)
        );

        let envelope = JobEnvelope {
            id: tp_domain::ids::JobId::new(),
            kind: SYNC_JOB_KIND.to_owned(),
            workspace_id: None,
            payload: queued.payload.clone(),
            attempt: 1,
        };
        let parsed = SyncPayload::from_envelope(&envelope)
            .expect("what this tick queues must be what the handler reads");
        assert_eq!(parsed.mailbox_id, mailbox);
        assert_eq!(parsed.folder_id, folder.as_uuid());
    }

    #[test]
    fn the_job_is_scoped_to_the_folders_workspace() {
        // A `mailbox.sync` with no workspace would be a cross-tenant fetch.
        let workspace = WorkspaceId::new();
        let queued = sync_job(
            workspace,
            MailboxId::new(),
            MailboxFolderId::new(),
            Utc::now(),
        );
        assert_eq!(queued.workspace_id, Some(workspace));
    }

    #[test]
    fn the_sweep_only_polls_folders_a_message_can_arrive_in() {
        // Asserted against the statement this module actually sends, not a
        // paraphrase of it.
        assert_eq!(SYNCED_ROLES, &["inbox", "junk"]);
        for role in SYNCED_ROLES {
            assert!(
                CLAIM_SQL.contains(&format!("'{role}'")),
                "{role} is documented as swept but is not in the predicate"
            );
        }
        for role in ["sent", "drafts", "trash", "archive"] {
            assert!(
                !CLAIM_SQL.contains(&format!("'{role}'")),
                "{role} is our own copy or nothing a recipient writes to"
            );
        }
    }

    #[test]
    fn a_paused_folder_or_a_dead_mailbox_is_not_polled() {
        assert!(CLAIM_SQL.contains("f.sync_state <> 'paused'"));
        assert!(CLAIM_SQL.contains("m.status = 'active'"));
        assert!(CLAIM_SQL.contains("m.deleted_at is null"));
    }

    #[test]
    fn the_claim_moves_the_cursor_so_the_sweep_cannot_spin() {
        // The dedupe key only collapses enqueues while a job is queued. Without
        // this update the folder is due again on the very next scan and the
        // tick becomes a busy loop against every mailbox in the estate.
        assert!(CLAIM_SQL.contains("set next_sync_at = $2"));
        assert!(CLAIM_SQL.contains("returning id, workspace_id, mailbox_id"));
        assert!(
            CLAIM_SQL.contains("for update of f skip locked"),
            "two schedulers must split the batch rather than both claim it"
        );
    }

    #[test]
    fn the_claim_uses_bind_parameters_only() {
        // `query!` is banned in this workspace and interpolation into SQL is
        // how that ban gets quietly undone.
        assert!(
            CLAIM_SQL.contains("$1")
                && CLAIM_SQL.contains("$2")
                && CLAIM_SQL.contains("$3")
                && CLAIM_SQL.contains("$4")
        );
        assert!(!CLAIM_SQL.contains('{'), "no formatting into the statement");
    }

    /// The claim names its workspace, or it reads nothing on a hardened
    /// deployment.
    ///
    /// Without `f.workspace_id = $4` the statement is instance-wide, and an
    /// instance-wide read of `mailbox_folder` returns **zero rows** as
    /// `outhey_app`: the table's only policy is
    /// `workspace_id = tp_current_workspace()`, and a bare
    /// `WorkspaceScope::system()` leaves that GUC empty. The tick would claim
    /// nothing, enqueue nothing and report success while inbound mail stopped.
    ///
    /// Asserting the predicate rather than the scope because the scope is a
    /// runtime value and this is the half a compiler can check.
    #[test]
    fn the_claim_is_scoped_to_one_workspace() {
        assert!(
            CLAIM_SQL.contains("f.workspace_id = $4"),
            "the claim must name its workspace: {CLAIM_SQL}"
        );
    }

    #[test]
    fn the_ceiling_is_reported_rather_than_silently_dropping_folders() {
        let report = SyncPlanReport {
            folders: usize::try_from(FOLDERS_PER_TICK).unwrap_or(usize::MAX),
            enqueued: 1,
            collapsed: 0,
            more_to_come: true,
        };
        let json = serde_json::to_value(report).expect("serialises onto the tick row");
        assert_eq!(json["more_to_come"], true);
        assert_eq!(json["folders"], serde_json::json!(FOLDERS_PER_TICK));
    }

    #[test]
    fn the_poll_interval_is_the_one_the_imap_service_states() {
        // The claim pushes `next_sync_at` forward by exactly the interval the
        // service documents to operators, so "how quickly does a reply appear"
        // has one answer in the codebase rather than two.
        assert_eq!(POLL_INTERVAL, std::time::Duration::from_mins(1));
    }
}
