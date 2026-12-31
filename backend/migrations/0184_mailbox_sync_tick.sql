-- The `mailbox_sync` scheduler tick.
--
-- `0085_imap_sync.sql` gave `mailbox_folder` a `next_sync_at` column and an
-- index on it, which only makes sense if something sweeps it. Nothing did.
-- `scheduler_tick` was seeded once, in 0061, before the inbound path existed,
-- so there has never been a row for the poll that turns "this folder is due"
-- into a queued `mailbox.sync` job. The IDLE supervisor
-- (`tp_app::services::imap`) can enqueue one, but nothing in the workspace
-- constructs a supervisor, so in practice no `mailbox.sync` was ever queued:
-- no reply, no asynchronous bounce and no ARF complaint could reach this
-- instance at all, and no error anywhere said so.
--
-- This row is the correctness floor. The handler is
-- `tp_app::scheduler::mailbox_sync::MailboxSyncTick`, registered in
-- `backend/src/cli/worker.rs`, whose tests assert this name in both directions
-- — a seeded tick with no handler is postponed unread once an interval
-- forever, which is precisely how `campaign_plan` stayed invisible.
--
-- Migrations are forward-only, so this is a new file rather than an edit to
-- 0061. `on conflict do nothing` because a re-run must not fail and must not
-- reset an operator's `next_run_at`.
--
-- 60 s matches `tp_app::services::imap::POLL_INTERVAL`, the interval the
-- connection test already reports to operators as the non-IDLE polling
-- cadence, so the product states one number rather than two.
--
-- objid 16 is the next free advisory lock id after 0061's fifteen; the column
-- is `unique`, so a collision would fail this migration rather than silently
-- serialise two unrelated ticks against each other.

insert into scheduler_tick
    (name, advisory_lock_objid, interval_seconds, requires_flag) values
    ('mailbox_sync', 16, 60, null)
on conflict (name) do nothing;
