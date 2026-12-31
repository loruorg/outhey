create table rate_bucket (
    subject_key  text        not null check (length(subject_key) between 1 and 200),
    class        text        not null
        check (class in ('auth','read','write','bulk','send','expensive','analytics',
                         'tracking','public','webhook_ingest')),
    window_start timestamptz not null,
    count        int         not null default 0 check (count >= 0),
    -- Token-bucket columns, used by the `send` class only. Refilled arithmetically
    -- on read inside the same upsert, so it is still one statement.
    tokens       real,
    refilled_at  timestamptz,
    primary key (subject_key, class, window_start)
) partition by range (window_start);

create table rate_bucket_default partition of rate_bucket default;

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('rate_bucket', 'window_start', 'timestamptz', 'day', 7, 2,
     'autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_cost_delay = 0, fillfactor = 60',
     'One upsert per API request. Windows are disposed by partition drop, never DELETE.');

create table idempotency_key (
    workspace_id  uuid        not null references workspace(id) on delete cascade,
    key           text        not null check (length(key) between 1 and 255),
    method        text        not null check (method in ('POST','PATCH','PUT','DELETE')),
    path          text        not null,
    request_hash  bytea       not null check (octet_length(request_hash) = 32),
    state         text        not null check (state in ('in_flight','complete')),
    status_code   int         check (status_code between 100 and 599),
    response_body jsonb,
    created_at    timestamptz not null default now(),
    completed_at  timestamptz,
    expires_at    timestamptz not null,
    primary key (workspace_id, key),
    constraint idempotency_complete_shape check (
        (state = 'complete') = (status_code is not null and completed_at is not null))
);

create index idempotency_key_expiry_idx on idempotency_key (expires_at);

alter table idempotency_key set (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.05);

alter table idempotency_key enable row level security;
alter table idempotency_key force  row level security;
create policy idempotency_key_tenant on idempotency_key
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('rate_bucket',
     'Rate-limit windows keyed by an opaque subject string; design-api s3.1 states rate-limit state is not tenant-readable content.');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
