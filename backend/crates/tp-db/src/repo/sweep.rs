//! The rotation every instance-wide sweep enumerates through.
//!
//! # One constant, one door, one cursor
//!
//! Eight sweeps visit "every workspace on the instance". Before this module
//! they each named their own per-tick ceiling — eight definitions, three values
//! (`200`, `5_000`, `10_000`) — and every one of them called
//! [`crate::repo::analytics::workspace_ids_after`] with `after = None`.
//! Workspace ids are UUIDv7 and sort oldest-first, so `order by id limit N`
//! with no cursor returns *the same N workspaces on every tick, for ever*. Past
//! the Nth workspace nothing was ever swept, and every tick reported success
//! with a clean count, because from inside a page a fixed prefix and a complete
//! pass are indistinguishable.
//!
//! Raising N moves the cliff. This module removes it: the page a sweep gets
//! starts where its last page stopped, and wraps at the end of the estate.
//!
//! # The freshness bound this buys, which is the point of the whole change
//!
//! For a sweep with page size `P` (below), tick interval `T`, and `N` live
//! workspaces, a complete rotation takes `ceil(N / P)` ticks — one extra when
//! `N` is an exact multiple of `P`, because the wrap is detected by a page that
//! comes back short. So **every live workspace is visited at least once every
//! `(floor(N / P) + 1) × T`**, whatever `N` is. At `N ≤ P` that is one tick,
//! which is what every instance under five thousand workspaces already had; the
//! change is that past `P` the guarantee degrades to a longer period instead of
//! degrading to *never*. `docs/self-host/runbook.md` states the bound per tick.
//!
//! # Why the cursor is a table row and not a process variable
//!
//! A cursor in memory restarts at the head of the estate on every process
//! start. An instance that redeploys or restarts more often than a rotation
//! takes would re-freeze on the prefix and be indistinguishable from the defect
//! this fixes — worst on the smallest deployments, which restart most often.
//! `0205_workspace_sweep_cursor.sql` holds one row per sweep.
//!
//! # What a caller must do, and what happens when it forgets
//!
//! [`next_page`] hands out a page and does **not** move the cursor. The caller
//! moves it by calling [`WorkspacePage::commit`] (whole page done) or
//! [`WorkspacePage::commit_through`] (stopped early — the cursor parks on the
//! last workspace actually finished, so an unfinished tail is picked up next
//! tick rather than skipped). A caller that drops the page without committing
//! re-reads the same prefix next tick, which is the original defect; that is
//! why [`WorkspacePage`] is `#[must_use]` and why
//! `backend/tests/sweep_rotation.rs` asserts, per named sweep, that a real tick
//! moves the row.
//!
//! Committing *after* the work — rather than when the page is handed out —
//! means a process killed mid-page repeats that page instead of skipping it.
//! For a retention pass or an alert evaluation, repeating is free (both are
//! idempotent) and skipping is a missed deletion or a missed auto-pause.

use sqlx::PgConnection;
use tp_domain::ids::{MailboxId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// Workspaces one sweep visits per tick.
///
/// **The** per-tick page size: one definition for all eight sweeps, replacing
/// the eight that disagreed three ways. `WORKSPACES_PER_TICK` in
/// `analytics_rollup`, `alert_evaluate` and `retention` was `200`; in
/// `usage_rollup`, `campaign_plan`, `warmup_send` and `mailbox_sync` it was
/// `5_000`; in `mailbox_allowance` it was `10_000`.
///
/// # Why five thousand and not the smallest of those
///
/// With a rotation in place the page size no longer decides *whether* a
/// workspace is swept, only how many ticks a full pass takes — so the choice is
/// between per-tick cost and rotation latency, and it is the same choice for
/// every sweep because the interval, not the page, is what already differs
/// between them (`scheduler_tick.interval_seconds`, 30 s to 24 h).
///
/// Five thousand is the largest value any sweep used before this change bar
/// one, which is what makes it the only value that regresses nothing: at
/// `N ≤ 5_000` every sweep still visits the whole estate every tick, exactly as
/// the four `5_000` sweeps did. Choosing `200` instead would have turned
/// `campaign_plan` on a 2 000-workspace instance from "every campaign planned
/// every minute" into "every campaign planned every ten minutes" — trading a
/// silent correctness defect for a visible latency one on estates that are
/// currently fine.
///
/// `mailbox_allowance` is the one sweep this lowers (`10_000` → `5_000`). It
/// loses nothing: its own work ceiling is `MAILBOXES_PER_TICK = 5_000`, which
/// stopped it long before the workspace page did, and with the rotation its
/// coverage is complete either way — one extra hourly tick to come round on an
/// estate larger than five thousand workspaces.
///
/// # What a full page costs, measured
///
/// `backend/tests/sweep_rotation.rs` builds an estate larger than this and times
/// each tick. On PostgreSQL 17.10 at **5 260 live workspaces**, one tick over a
/// full page of *empty* workspaces took:
///
/// | sweep | interval | one full page |
/// |---|---|---|
/// | `analytics_rollup` | 30 s | 3.1 s |
/// | `protection_evaluate` | 60 s | 13.5 s |
/// | `retention_prune` | 1 h | 34.3 s |
/// | the other five together | — | 4.4 s |
///
/// Read those as a **floor**: the workspaces held no events, no campaigns and no
/// mailboxes, so the per-workspace probes are the whole cost. They are here
/// because raising the three `200` sweeps to this page is a real change in what
/// one tick does, and "survivable" should be a number somebody can re-measure
/// rather than a word. The one to watch is `protection_evaluate`: 13.5 s of a
/// 60-second interval, and it does five unconditional reads per workspace where
/// the rollup does one indexed probe.
///
/// A single-process deployment runs the ticks that are due in one scan **one
/// after another** (`scheduler::tick::Scheduler::run`), so a long tick delays the
/// others behind it — `retention_prune`'s 34 s once an hour is the largest such
/// delay this page size introduces. `docs/self-host/runbook.md` says so where an
/// operator will meet it.
pub const WORKSPACES_PER_SWEEP: i64 = 5_000;

/// The name of a sweep, as it is keyed in `workspace_sweep_cursor`.
///
/// A `&'static str` because a sweep's name is a property of the code, never of
/// a request: the row is looked up by it on every tick, and a name assembled at
/// runtime would silently start a fresh rotation at the head of the estate.
pub type SweepName = &'static str;

/// One tick's worth of workspaces, and the cursor move that goes with it.
///
/// Must be committed — see the module docs. The `#[must_use]` is not decoration:
/// dropping this without committing is precisely the defect the module exists to
/// remove, and it leaves no trace at runtime.
#[must_use = "the cursor only moves when the page is committed; a dropped page re-sweeps \
              the same prefix on the next tick, which is the defect this type exists to end"]
#[derive(Debug, Clone)]
pub struct WorkspacePage {
    sweep: SweepName,
    workspaces: Vec<WorkspaceId>,
    /// Whether this page ran off the end of the estate, so committing it whole
    /// completes a rotation and resets the cursor.
    last_of_rotation: bool,
}

impl WorkspacePage {
    /// The workspaces to visit, in `id` order.
    #[must_use]
    pub fn workspaces(&self) -> &[WorkspaceId] {
        &self.workspaces
    }

    /// How many workspaces this page holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.workspaces.len()
    }

    /// Whether the page is empty, which on a live instance means the estate is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.workspaces.is_empty()
    }

    /// Whether committing this page whole completes a rotation.
    ///
    /// True when the page came back short of [`WORKSPACES_PER_SWEEP`], i.e. it
    /// reached the newest workspace on the instance. Reported so a tick can say
    /// "this pass saw the whole estate" and mean it.
    #[must_use]
    pub const fn completes_rotation(&self) -> bool {
        self.last_of_rotation
    }

    /// Whether there is more estate behind this page.
    ///
    /// The honest replacement for the `truncated` flags the sweeps used to set.
    /// Those meant "the tail is not being swept"; this means "the tail is next",
    /// which is a different statement and now a true one.
    #[must_use]
    pub const fn more_to_come(&self) -> bool {
        !self.last_of_rotation
    }

    /// Record that the whole page was processed.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn commit(self, conn: &mut PgConnection) -> Result<(), DbError> {
        let last = self.workspaces.last().copied();
        self.commit_through(conn, last).await
    }

    /// Record that the sweep got as far as `last_completed` and stopped.
    ///
    /// `None` means no workspace was finished, so the cursor does not move and
    /// the next tick re-reads this page. That is the correct behaviour for a
    /// tick that was cancelled at shutdown or that spent its work budget on the
    /// first workspace: the alternative is a page that is never visited again
    /// until the rotation comes round.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn commit_through(
        self,
        conn: &mut PgConnection,
        last_completed: Option<WorkspaceId>,
    ) -> Result<(), DbError> {
        let Some(last) = last_completed else {
            // Nothing finished. An empty page on a wrapped rotation is the one
            // case where that still has to reset the cursor, or a sweep whose
            // cursor sits past the newest workspace would never read a row
            // again.
            if self.last_of_rotation && self.workspaces.is_empty() {
                return advance(conn, self.sweep, None).await;
            }
            return Ok(());
        };
        let whole_page = self.workspaces.last().copied() == Some(last);
        if whole_page && self.last_of_rotation {
            advance(conn, self.sweep, None).await
        } else {
            advance(conn, self.sweep, Some(last)).await
        }
    }
}

/// The next page for a named sweep, resuming where the last tick stopped.
///
/// A page that comes back empty because the cursor is past the newest workspace
/// wraps and re-reads from the beginning **in the same call**, so a tick is
/// never wasted on the discovery that the rotation ended.
///
/// # Errors
///
/// Any database failure.
pub async fn next_page(
    conn: &mut PgConnection,
    sweep: SweepName,
) -> Result<WorkspacePage, DbError> {
    let after = cursor(conn, sweep).await?;
    let mut workspaces =
        crate::repo::analytics::workspace_ids_after(conn, after, WORKSPACES_PER_SWEEP).await?;
    let mut wrapped_now = false;
    if workspaces.is_empty() && after.is_some() {
        workspaces =
            crate::repo::analytics::workspace_ids_after(conn, None, WORKSPACES_PER_SWEEP).await?;
        wrapped_now = true;
    }
    let filled = i64::try_from(workspaces.len()).unwrap_or(i64::MAX) >= WORKSPACES_PER_SWEEP;
    if wrapped_now {
        tracing::debug!(
            sweep,
            workspaces = workspaces.len(),
            "the workspace sweep wrapped to the start of the estate"
        );
    }
    Ok(WorkspacePage {
        sweep,
        workspaces,
        // A short page is the end of the estate. A page that wrapped inside
        // this call and still filled is not: there is more behind it.
        last_of_rotation: !filled,
    })
}

/// Every live workspace, or a refusal. Never a prefix.
///
/// See [`whole_estate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WholeEstate {
    /// Every live workspace on the instance, oldest id first.
    All(Vec<WorkspaceId>),
    /// The estate holds more live workspaces than the caller's ceiling, and
    /// **no list is returned**. The ids read on the way to finding that out are
    /// discarded on purpose: handing them back would hand back a fixed prefix
    /// of the estate, which is the defect this module exists to end.
    ///
    /// Carries the ceiling that was exceeded, not the estate's size — counting
    /// the rest would cost the scan this refusal is avoiding.
    LargerThan(i64),
}

/// Read **every** live workspace, or refuse.
///
/// # Why this is not [`next_page`], and must not become it
///
/// [`next_page`] serves work that is *per workspace*: visiting a workspace is
/// useful on its own, so a page is progress and the cursor makes the rotation
/// complete over time. Some instance-wide work is not like that. A **maximum
/// over the estate** — `services::retention`'s instance floor is the one in
/// this tree — is only correct when every workspace has been seen: a maximum
/// over one page is a *lower bound* on the real one, and acting on a lower
/// bound where the action is a partition drop deletes data the unread half of
/// the estate is entitled to.
///
/// So this function has exactly two answers, and "some of the estate" is not
/// one of them. A caller that gets [`WholeEstate::LargerThan`] must fall back
/// to something it can prove is safe without the estate — it must not use a
/// partial answer, and there is deliberately no partial answer to use.
///
/// # Cost
///
/// Keyset pages of [`WORKSPACES_PER_SWEEP`] until the estate runs out, so
/// `ceil(N / 5000) + 1` cheap indexed reads for `N ≤ ceiling`, and two for the
/// refusal on any estate past it. This is the enumeration only; whatever the
/// caller does per workspace is its own budget to defend.
///
/// # Errors
///
/// Any database failure.
pub async fn whole_estate(conn: &mut PgConnection, ceiling: i64) -> Result<WholeEstate, DbError> {
    let mut ids: Vec<WorkspaceId> = Vec::new();
    let mut after: Option<WorkspaceId> = None;
    loop {
        let page =
            crate::repo::analytics::workspace_ids_after(&mut *conn, after, WORKSPACES_PER_SWEEP)
                .await?;
        // A short page reached the newest workspace. Read before the ids are
        // moved into the accumulator.
        let short = i64::try_from(page.len()).unwrap_or(i64::MAX) < WORKSPACES_PER_SWEEP;
        after = page.last().copied();
        ids.extend(page);
        // The ceiling is checked *before* the short-page exit, so a ceiling
        // below one page is honoured rather than quietly exceeded.
        if i64::try_from(ids.len()).unwrap_or(i64::MAX) > ceiling {
            return Ok(WholeEstate::LargerThan(ceiling));
        }
        if short {
            return Ok(WholeEstate::All(ids));
        }
    }
}

/// Where a sweep stopped last time, or `None` for "the start of the estate".
///
/// # Errors
///
/// Any database failure.
pub async fn cursor(
    conn: &mut PgConnection,
    sweep: SweepName,
) -> Result<Option<WorkspaceId>, DbError> {
    // outhey:cross-tenant-ok sweep bookkeeping: `workspace_sweep_cursor` holds
    // one row per sweep and no tenant data — it is registered in
    // `rls_exempt_table` by 0205 for exactly that reason — and the workspace id
    // it stores is a cursor position, not a row anybody may read through.
    let row: Option<(Option<Uuid>,)> =
        sqlx::query_as("select after_workspace_id from workspace_sweep_cursor where sweep = $1")
            .bind(sweep)
            .fetch_optional(conn)
            .await?;
    Ok(row.and_then(|(id,)| id).map(WorkspaceId::from_uuid))
}

/// The last mailbox in an unfinished workspace. Removing the workspace must
/// never cause its successor to start partway through its own mailbox list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct MailboxPosition {
    partial_workspace_id: WorkspaceId,
    after_mailbox_id: MailboxId,
}

impl MailboxPosition {
    pub async fn load(conn: &mut PgConnection, sweep: SweepName) -> Result<Option<Self>, DbError> {
        // outhey:cross-tenant-ok workspace_sweep_cursor is scheduler metadata keyed by sweep.
        Ok(sqlx::query_as(
            "select partial_workspace_id, after_mailbox_id from workspace_sweep_cursor
             where sweep = $1 and partial_workspace_id is not null",
        )
        .bind(sweep)
        .fetch_optional(conn)
        .await?)
    }

    #[must_use]
    pub fn after(self, workspace: WorkspaceId) -> Option<MailboxId> {
        (workspace == self.partial_workspace_id).then_some(self.after_mailbox_id)
    }

    /// Each query reads one more ID than it can process. An exact fit must
    /// advance the workspace cursor instead of scheduling an empty pass.
    pub fn trim<T>(
        workspace: WorkspaceId,
        rows: &mut Vec<T>,
        budget: usize,
        id: impl FnOnce(&T) -> MailboxId,
    ) -> Option<Self> {
        if rows.len() <= budget {
            return None;
        }
        rows.truncate(budget);
        Some(Self {
            partial_workspace_id: workspace,
            after_mailbox_id: id(rows.last()?),
        })
    }

    pub async fn save(
        self,
        conn: &mut PgConnection,
        sweep: SweepName,
        completed: Option<WorkspaceId>,
    ) -> Result<(), DbError> {
        // outhey:cross-tenant-ok workspace_sweep_cursor is scheduler metadata keyed by sweep.
        sqlx::query(
            "insert into workspace_sweep_cursor
                 (sweep, after_workspace_id, partial_workspace_id, after_mailbox_id)
             values ($1, $2, $3, $4)
             on conflict (sweep) do update set
                 after_workspace_id = coalesce($2, case when workspace_sweep_cursor.after_workspace_id < $3
                     then workspace_sweep_cursor.after_workspace_id end),
                 partial_workspace_id = $3, after_mailbox_id = $4, updated_at = now()",
        )
        .bind(sweep)
        .bind(completed)
        .bind(self.partial_workspace_id)
        .bind(self.after_mailbox_id)
        .execute(conn)
        .await?;
        Ok(())
    }
}

/// Move a sweep's cursor. `None` completes a rotation and starts the next one.
///
/// Prefer [`WorkspacePage::commit`]; this is public for the one sweep that
/// cannot use the shared page because it reads a column alongside the id
/// (`scheduler::mailbox_allowance`, which needs each workspace's timezone).
///
/// # Errors
///
/// Any database failure.
pub async fn advance(
    conn: &mut PgConnection,
    sweep: SweepName,
    next: Option<WorkspaceId>,
) -> Result<(), DbError> {
    let wrapped = next.is_none();
    // outhey:cross-tenant-ok sweep bookkeeping: `workspace_sweep_cursor` is
    // instance infrastructure with no tenant data, registered in
    // `rls_exempt_table` by 0205. The upsert is keyed on the sweep's own name,
    // so two sweeps can never move each other's cursor.
    sqlx::query(
        "insert into workspace_sweep_cursor \
             (sweep, after_workspace_id, rotations, last_wrapped_at, updated_at) \
         values ($1, $2, case when $3 then 1 else 0 end, \
                 case when $3 then now() else null end, now()) \
         on conflict (sweep) do update \
             set after_workspace_id = excluded.after_workspace_id, \
                 partial_workspace_id = null, after_mailbox_id = null, \
                 rotations = workspace_sweep_cursor.rotations \
                             + case when $3 then 1 else 0 end, \
                 last_wrapped_at = case when $3 then now() \
                                        else workspace_sweep_cursor.last_wrapped_at end, \
                 updated_at = now()",
    )
    .bind(sweep)
    .bind(next.map(|id| id.as_uuid()))
    .bind(wrapped)
    .execute(conn)
    .await?;
    Ok(())
}

/// A sweep's cursor row, for operators and for the rotation test.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SweepCursor {
    /// The sweep's name.
    pub sweep: String,
    /// Where it stopped, or `None` at the start of a rotation.
    pub after_workspace_id: Option<Uuid>,
    /// How many complete rotations it has finished.
    pub rotations: i64,
    /// When the most recent rotation completed.
    pub last_wrapped_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the row last moved.
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Every sweep cursor, oldest name first.
///
/// The operator's answer to "has this sweep been all the way round since I
/// deployed", which before `0205` could not be asked at all.
///
/// # Errors
///
/// Any database failure.
pub async fn all_cursors(conn: &mut PgConnection) -> Result<Vec<SweepCursor>, DbError> {
    // outhey:cross-tenant-ok sweep bookkeeping: `workspace_sweep_cursor` is
    // instance infrastructure with no tenant data, registered in
    // `rls_exempt_table` by 0205.
    let rows = sqlx::query_as::<_, SweepCursor>(
        "select sweep, after_workspace_id, rotations, last_wrapped_at, updated_at \
           from workspace_sweep_cursor order by sweep",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows)
}
