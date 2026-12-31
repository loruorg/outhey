-- Only the last active page in each browser session matters. This state can
-- disappear on a database restart and must stay out of the replication log.
create unlogged table workspace_presence (
    workspace_id uuid not null references workspace(id) on delete cascade,
    session_id uuid not null references session(id) on delete cascade,
    user_id uuid not null references app_user(id) on delete cascade,
    tab_id uuid not null,
    page text not null check (page in (
        'overview', 'inbox', 'calendar', 'campaigns', 'leads', 'pipeline', 'automations',
        'social', 'mailboxes', 'warmup', 'placement', 'domains', 'measure', 'team',
        'integrations', 'settings', 'imports', 'verification', 'ai', 'operations',
        'incidents', 'tracking-domains'
    )),
    seen_at timestamptz not null,
    expires_at timestamptz not null,
    primary key (workspace_id, session_id)
);
create index workspace_presence_expiry on workspace_presence (workspace_id, expires_at);
select tp_apply_tenant_rls('workspace_presence');
grant select, insert, update, delete on workspace_presence to outhey_app;
