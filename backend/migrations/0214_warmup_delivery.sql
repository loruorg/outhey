-- The queue can replay a job. Only a queued delivery may enter SMTP.
create table warmup_delivery (
    id uuid primary key,
    workspace_id uuid not null references workspace(id) on delete cascade,
    recipient_workspace_id uuid not null references workspace(id) on delete cascade,
    sender_id uuid not null references mailbox(id) on delete cascade,
    recipient_id uuid not null references mailbox(id) on delete cascade,
    pairing_id uuid unique references warmup_pairing(id) on delete cascade,
    pool_id uuid references warmup_pool(id) on delete cascade,
    parent_id uuid unique references warmup_delivery(id) on delete cascade,
    purpose text not null check (purpose in ('seed','pair','reply')),
    status text not null default 'queued' check (status in ('queued','sending','sent','skipped','failed','unknown')),
    failure text,
    created_at timestamptz not null default now(),
    sent_at timestamptz,
    mime_id text unique,
    placement text check (placement in ('inbox','spam','other_folder','undelivered')),
    folder text,
    resolved_at timestamptz,
    attempts smallint not null default 0,
    check (sender_id <> recipient_id),
    check ((purpose = 'pair') = (pairing_id is not null)),
    check ((purpose = 'reply') = (parent_id is not null)),
    check ((purpose = 'seed') = (pool_id is null)),
    check (purpose <> 'seed' or recipient_workspace_id = workspace_id),
    check ((placement is null) = (resolved_at is null))
);
create index warmup_delivery_sender on warmup_delivery (workspace_id,sender_id,created_at desc);
create index warmup_delivery_recipient on warmup_delivery (recipient_workspace_id,recipient_id,created_at desc);
create index warmup_delivery_tests on warmup_delivery (workspace_id,created_at desc) where purpose='seed';
alter table warmup_delivery enable row level security;
alter table warmup_delivery force row level security;
create policy warmup_delivery_tenant on warmup_delivery
    using (workspace_id = tp_current_workspace() or recipient_workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
grant select, insert, update, delete on warmup_delivery to outhey_app;

-- Warmup enrollment and the mailbox list must show the same state.
create function sync_warmup_enrollment() returns trigger language plpgsql as $$
begin
    update mailbox
       set warmup_state = case
             when new.enabled then 'ramping'
             when new.auto_disabled_at is not null then 'degraded'
             when new.started_at is not null then 'paused'
             else 'disabled' end::mailbox_warmup_state
     where workspace_id = new.workspace_id and id = new.mailbox_id;
    update warmup_pool_member
       set state = 'left', left_at = now()
     where workspace_id = new.workspace_id and mailbox_id = new.mailbox_id and left_at is null
       and (not new.enabled or pool_id is distinct from new.pool_id);
    return new;
end
$$;
create trigger warmup_enrollment after insert or update of enabled, pool_id on warmup_setting
for each row execute function sync_warmup_enrollment();
