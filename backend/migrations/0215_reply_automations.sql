create table automation (
    id uuid primary key,
    workspace_id uuid not null references workspace(id) on delete cascade,
    name text not null check (char_length(btrim(name)) between 1 and 100),
    enabled boolean not null default false,
    revision int not null default 1 check (revision > 0),
    definition jsonb not null check (jsonb_typeof(definition) = 'object'),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (workspace_id, id)
);
create unique index automation_name on automation (workspace_id, lower(btrim(name)));
create index automation_active on automation (workspace_id, (definition->>'trigger')) where enabled;
create trigger automation_touch before update on automation
    for each row execute function tp_touch_updated_at();
select tp_apply_tenant_rls('automation');
grant select, insert, update, delete on automation to outhey_app;

-- Only action outcomes belong in history. Mail stays in the inbox.
create table automation_run (
    id uuid primary key,
    workspace_id uuid not null references workspace(id) on delete cascade,
    automation_id uuid not null,
    revision int not null check (revision > 0),
    message_id uuid not null,
    thread_id uuid not null references thread(id) on delete cascade,
    matched boolean not null,
    results jsonb not null check (jsonb_typeof(results) = 'array'),
    created_at timestamptz not null default now(),
    foreign key (workspace_id, automation_id) references automation(workspace_id, id) on delete cascade,
    unique (automation_id, message_id)
);
create index automation_history on automation_run (workspace_id, created_at desc, id desc);
create index automation_run_thread on automation_run (thread_id);
select tp_apply_tenant_rls('automation_run');
grant select, insert, update on automation_run to outhey_app;
