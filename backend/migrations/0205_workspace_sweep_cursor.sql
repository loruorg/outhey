-- Where each instance-wide sweep got to last time.
--
-- # The defect this exists to end
--
-- Eight sweeps enumerate the estate with
-- `select id from workspace where deleted_at is null order by id limit N`, and
-- every one of them passed `after = null`. Workspace ids are UUIDv7, which sort
-- oldest-first, so "the first N by id" is the same N workspaces on every tick
-- for the life of the instance. Past the Nth workspace nothing was ever swept:
--
--   * `protection_evaluate` (N was 200) is the auto-pause that protects sending
--     reputation. Past the 200th workspace no rule was ever evaluated, so a
--     bounce storm ran to completion with nothing to stop it.
--   * `retention_prune` (N was 200) is a compliance control. Past the 200th
--     workspace the row-level passes never ran, so data an operator promised to
--     delete was kept indefinitely.
--   * `analytics_rollup` (N was 200) produced *wrong* numbers rather than none:
--     the workspace's facts simply stopped advancing while the API kept serving
--     them.
--   * `usage_close_hour`, `credit_reservation_sweep`, `stripe_meter_ship`,
--     `billing_reconcile`, `campaign_plan`, `warmup_pair`, `mailbox_sync` and
--     `mailbox_allowance` (N was 5 000 or 10 000) had the same shape one tier
--     further out.
--
-- Each tick reported success with a clean count throughout, because from inside
-- a page there is no difference between "swept everything" and "swept the same
-- prefix again".
--
-- Raising N moves the cliff; it does not remove it. This table removes it: a
-- sweep resumes from where the last tick stopped and wraps at the end, so every
-- live workspace is visited within a bounded number of ticks whatever the
-- estate's size. The bound is stated in `docs/self-host/runbook.md`.
--
-- # Why a table and not memory
--
-- A cursor in a process variable resets to the head of the estate every time
-- the process restarts. An instance that redeploys, crashes or scales down
-- often enough would re-freeze on the prefix and look exactly like the defect
-- being fixed here — worst on the smallest deployments, which restart most.
--
-- # Why one row per sweep and not a column on `scheduler_tick`
--
-- `usage_rollup::workspace_page` is shared by four named ticks that must
-- rotate independently, and `retention_prune`'s per-workspace pass is only one
-- half of its tick (the partition pass is instance-wide and unbounded). The key
-- is therefore the sweep, which is not always the tick. Sweeps also outlive
-- their rows harmlessly: a retired sweep leaves a row that no longer moves,
-- which is a fact an operator can read rather than a schema change.
--
-- No `workspace_id` column, deliberately: this is instance infrastructure and
-- `after_workspace_id` is a *cursor position*, not tenant data. It is named so
-- that `tests/rls_posture.rs`'s `pg_attribute` scan does not mistake it for a
-- tenant column, and registered in `rls_exempt_table` below because
-- `0001_foundation.sql` requires every table with no tenancy to be a reviewable
-- row rather than a silent omission.

create table workspace_sweep_cursor (
    -- The sweep's stable name. Not a foreign key to `scheduler_tick.name`:
    -- four sweeps share one enumerator across four ticks, and a sweep may be
    -- driven by a test or an operator command that has no tick row at all.
    sweep              text        primary key
        check (sweep ~ '^[a-z][a-z0-9_]*$'),
    -- The last workspace id the sweep finished with, or null for "start at the
    -- beginning of the estate". Not a foreign key: a workspace deleted after
    -- the cursor stopped on it must not delete the cursor or block the delete,
    -- and `id > $1` needs only the value, never the row.
    after_workspace_id uuid,
    -- Completed rotations. The number that answers "has this sweep been all the
    -- way round since I deployed", which is the question the old code could not
    -- answer at all.
    rotations          bigint      not null default 0 check (rotations >= 0),
    -- When the most recent rotation completed. Null until the first wrap, which
    -- is itself informative on an estate larger than one page.
    last_wrapped_at    timestamptz,
    updated_at         timestamptz not null default now()
);

comment on table workspace_sweep_cursor is
    'One row per instance-wide sweep: where it stopped last tick, so the next tick resumes there '
    'and wraps at the end of the estate instead of re-visiting the oldest page for ever.';

comment on column workspace_sweep_cursor.after_workspace_id is
    'Keyset cursor: the next page is `where id > after_workspace_id order by id`. Null means the '
    'next page starts at the oldest live workspace.';

-- The application role reads and advances its own cursors. No `delete`: nothing
-- in the application removes a cursor, and a sweep that has been retired should
-- leave its last position visible until a migration says otherwise.
grant select, insert, update on workspace_sweep_cursor to outhey_app;

insert into rls_exempt_table (table_name, reason) values
    ('workspace_sweep_cursor',
     'Sweep bookkeeping: one row per instance-wide sweep, holding a workspace id as a cursor '
     'position and no tenant data.');
