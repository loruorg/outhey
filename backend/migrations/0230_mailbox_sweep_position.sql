-- A mailbox batch can end midway through one workspace. Keep the last fully
-- processed workspace separate from the position inside the unfinished one.
alter table workspace_sweep_cursor
    add column partial_workspace_id uuid,
    add column after_mailbox_id uuid,
    add constraint workspace_sweep_mailbox_pair check (
        (partial_workspace_id is null) = (after_mailbox_id is null)
    );
