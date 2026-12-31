create table retention_class (
    key           text    primary key check (key ~ '^[a-z][a-z0-9_]*$'),
    description   text    not null,
    default_days  int     check (default_days is null or default_days > 0),  -- NULL = keep forever
    -- Which physical table the retention job acts on, and how.
    target_table  text    not null,
    method        text    not null check (method in ('partition_drop','row_delete','bytes_only')),
    -- `bytes_only` drops the artefact payload but keeps the counting row, which is
    -- how retention can shrink storage without corrupting analytics.
    min_days      int     not null default 1 check (min_days >= 1),
    tenant_editable boolean not null default true
);

insert into retention_class
 (key, description, default_days, target_table, method, min_days, tenant_editable) values
 ('message_raw',       'Raw MIME of stored messages',            180, 'message_artifact', 'bytes_only',     7,  true),
 ('smtp_transcript',   'Verbatim SMTP conversations',             30, 'message_artifact', 'bytes_only',     3,  true),
 ('message_event',     'Per-message delivery/engagement events', 400, 'message_event',    'partition_drop', 30, true),
 ('event_log',         'Domain event log',                       730, 'event',            'partition_drop', 30, true),
 ('webhook_delivery',  'Webhook attempt log',                     30, 'webhook_delivery', 'partition_drop', 7,  true),
 ('job_history',       'Archived job rows',                      180, 'job_archive',      'partition_drop', 7,  true),
 ('analytics_fine',    'fact_daily and mailbox x campaign grain', null, 'fact_daily',      'partition_drop', 365, true),
 ('analytics_coarse',  'Coarse daily rollups',                   null, 'fact_daily_workspace', 'row_delete', 365, true),
 ('idempotency_key',   'API idempotency records',                  1, 'idempotency_key',  'row_delete',     1,  false),
 ('rate_bucket',       'API rate-limit windows',                   2, 'rate_bucket',      'partition_drop', 1,  false),
 ('send_counter',      'Sending ceiling windows',                  2, 'send_counter',     'partition_drop', 1,  false),
 ('notification_delivery','Notification delivery log',             90, 'notification_delivery','row_delete', 7, true),
 ('usage_bucket',      'Raw metering buckets',                   420, 'usage_bucket',     'partition_drop', 400, false),
 ('report_share_access','Share-link access log',                  365, 'report_share_access','row_delete',  30, true);

create table retention_policy (
    workspace_id   uuid        not null references workspace(id) on delete cascade,
    class          text        not null references retention_class(key) on delete cascade,
    retain_days    int         check (retain_days is null or retain_days > 0),
    -- Incident-referenced artefacts survive a purge; this is the switch that makes
    -- "the evidence for this incident disappeared" impossible by default.
    pin_incident_referenced boolean not null default true,
    updated_by     uuid        references app_user(id) on delete set null,
    updated_at     timestamptz not null default now(),
    primary key (workspace_id, class)
);

alter table retention_policy enable row level security;
alter table retention_policy force  row level security;
create policy retention_policy_tenant on retention_policy
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

create table retention_run (
    id                uuid        primary key,
    workspace_id      uuid        references workspace(id) on delete cascade,  -- NULL = instance-wide
    class             text        not null references retention_class(key) on delete cascade,
    started_at        timestamptz not null,
    finished_at       timestamptz,
    status            text        not null default 'running'
        check (status in ('running','succeeded','failed','skipped')),
    cutoff            timestamptz not null,
    rows_deleted      bigint      not null default 0 check (rows_deleted      >= 0),
    partitions_dropped int        not null default 0 check (partitions_dropped >= 0),
    bytes_freed       bigint      not null default 0 check (bytes_freed       >= 0),
    rows_pinned       bigint      not null default 0 check (rows_pinned       >= 0),
    error             jsonb
);

create index retention_run_class_idx on retention_run (class, started_at desc);
create index retention_run_ws_idx    on retention_run (workspace_id, started_at desc);

alter table retention_run enable row level security;
alter table retention_run force  row level security;
create policy retention_run_tenant on retention_run
    using      (workspace_id is null or workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('retention_class',
     'Published retention catalogue; per-workspace choices live in retention_policy.');
