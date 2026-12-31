create table event (
    id            uuid        not null,          -- UUIDv7, generated in Rust
    occurred_at   timestamptz not null,
    workspace_id  uuid,                           -- NULL only for instance-level events
    type          text        not null
        references webhook_event_type(name) on delete restrict,
    -- Correlation columns are denormalised deliberately: webhook filtering, the SSE
    -- fan-out and the activity stream all filter on them, and a join per event at
    -- this volume is not affordable.
    resource_type text        not null
        check (resource_type in ('lead','campaign','mailbox','domain','thread','message',
                                 'scheduled_send','deal','task','job','workspace','member',
                                 'api_key','webhook','agent','import_batch','placement_test',
                                 'automation','integration','subscription','incident')),
    resource_id   uuid        not null,
    campaign_id   uuid,
    lead_id       uuid,
    mailbox_id    uuid,
    thread_id     uuid,
    actor_kind    text        not null default 'system'
        check (actor_kind in ('user','api_key','system','automation','agent','provider')),
    actor_user_id    uuid,
    actor_api_key_id uuid,
    -- The serialized payload as it will be signed and delivered. Stored, not rebuilt,
    -- so a replay months later delivers byte-identical content to the original.
    data          jsonb       not null default '{}'::jsonb,
    trace_id      text,
    -- Set by GDPR erasure: the row survives as proof the event happened, its
    -- personal data does not. Erasure rewrites `data` and sets this.
    redacted_at   timestamptz,
    primary key (id, occurred_at)
) partition by range (occurred_at);

create table event_default partition of event default;

-- Keyset pagination for GET /events and the activity stream: (occurred_at, id).
create index event_ws_time_idx   on event (workspace_id, occurred_at desc, id desc);
create index event_type_time_idx on event (workspace_id, type, occurred_at desc, id desc);
create index event_resource_idx  on event (workspace_id, resource_type, resource_id, occurred_at desc);
create index event_lead_idx      on event (workspace_id, lead_id, occurred_at desc)
    where lead_id is not null;
create index event_campaign_idx  on event (workspace_id, campaign_id, occurred_at desc)
    where campaign_id is not null;
-- Cheap range scan for the webhook replay job, which walks by time.
create index event_brin_idx      on event using brin (occurred_at) with (pages_per_range = 32);

alter table event enable row level security;
alter table event force  row level security;
create policy event_tenant_or_system on event
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('event', 'occurred_at', 'timestamptz', 'month', 3, 24,
     'autovacuum_vacuum_insert_scale_factor = 0.02, fillfactor = 100',
     'Insert-only except for GDPR redaction. 24 months default, overridden per '
     'workspace by retention_policy class event_log.');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
