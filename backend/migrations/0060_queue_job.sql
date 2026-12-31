create type job_status as enum (
    'queued', 'running', 'succeeded', 'failed', 'cancelled', 'expired', 'dead_lettered');

create table job (
    id               uuid        primary key,           -- UUIDv7, generated in Rust
    kind             text        not null
        check (kind ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$' and length(kind) <= 64),
    -- NULL = an instance-level job (retention, partition maintenance, DMARC ingest).
    workspace_id     uuid        references workspace(id) on delete cascade,
    -- Serialisation key: at most one job per lock_key runs at a time across the fleet.
    -- Convention: 'mailbox:<uuid>' | 'campaign:<uuid>' | 'domain:<name>' | 'workspace:<uuid>'
    --           | 'webhook:<uuid>:<resource-id>'.
    lock_key         text        check (lock_key is null or length(lock_key) between 1 and 200),
    -- Deduplication key: at most one *queued* job per dedupe_key. This is the queue's
    -- idempotency key. Convention: '<kind>:<subject-id>:<bucket>'.
    dedupe_key       text        check (dedupe_key is null or length(dedupe_key) between 1 and 200),
    priority         smallint    not null default 100 check (priority between 0 and 1000),
    run_at           timestamptz not null,
    status           job_status  not null default 'queued',
    attempts         int         not null default 0  check (attempts >= 0),
    max_attempts     int         not null default 5  check (max_attempts between 1 and 100),
    snoozes          int         not null default 0  check (snoozes >= 0),
    lease_seconds    int         not null default 120 check (lease_seconds between 5 and 86400),
    lease_expires_at timestamptz,
    locked_by        uuid,                              -- worker_instance.id, not FK: see below
    cancel_requested boolean     not null default false,
    outcome          text        check (outcome in ('done', 'no_op', 'snoozed', 'abandoned')),
    payload          jsonb       not null default '{}'::jsonb,
    result           jsonb,                             -- handler-supplied summary, bounded by the handler
    last_error       jsonb,                             -- structured, never a string (design-backend §13.4)
    trace_id         text        check (trace_id is null or length(trace_id) <= 64),
    enqueued_by      uuid,                              -- user.id when operator-triggered, else NULL
    created_at       timestamptz not null default now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    constraint job_lease_shape check (
        (status = 'running') = (lease_expires_at is not null and locked_by is not null)),
    constraint job_terminal_shape check (
        (status in ('succeeded','failed','cancelled','expired','dead_lettered'))
        = (finished_at is not null))
);

-- The claim index. Partial, so it stays small no matter how much history the table holds.
create index job_claim_idx on job (priority, run_at, id) where status = 'queued';

-- Enforces the lock_key invariant as a database constraint, not a convention.
-- After §1.4's claim query this can no longer fire in normal operation; if it does,
-- it is a real bug and the handler treats 23505 on this index as a hard error with
-- its own metric (tp_queue_lock_invariant_violation_total), never a retry.
create unique index job_running_lock_idx on job (lock_key)
    where status = 'running' and lock_key is not null;

-- Queue-level idempotency: at most one queued job per dedupe_key.
create unique index job_dedupe_idx on job (dedupe_key)
    where status = 'queued' and dedupe_key is not null;

-- Reaper: expired leases.
create index job_lease_idx on job (lease_expires_at) where status = 'running';

-- Archiver: terminal rows ready to move.
create index job_finished_idx on job (finished_at)
    where status in ('succeeded','failed','cancelled','expired','dead_lettered');

-- GET /jobs?type=&status=&created_after= — keyset paginated by (created_at, id).
create index job_ws_created_idx on job (workspace_id, created_at desc, id desc);
create index job_kind_status_idx on job (kind, status, created_at desc);

-- GET /queue/dead_letters, and the operator strip that counts them.
create index job_dead_idx on job (workspace_id, finished_at desc)
    where status in ('dead_lettered','expired');

-- GET /queue/items?mailbox_id=&campaign_id= filters on the lock_key prefix.
create index job_lock_key_idx on job (lock_key) where lock_key is not null;

alter table job enable row level security;
alter table job force  row level security;
create policy job_tenant_or_system on job
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

alter table job set (
    autovacuum_vacuum_scale_factor        = 0.01,   -- default 0.2 is far too lazy here
    autovacuum_analyze_scale_factor       = 0.01,
    autovacuum_vacuum_threshold           = 200,
    autovacuum_vacuum_cost_delay          = 0,      -- never throttle the queue's vacuum
    autovacuum_vacuum_cost_limit          = 2000,
    autovacuum_vacuum_insert_scale_factor = 0.05,
    fillfactor                            = 80      -- room for HOT updates of status/attempts
);
alter table job set (toast.autovacuum_vacuum_scale_factor = 0.05);

create table queue_lock (
    lock_key    text        primary key,
    job_id      uuid        not null,
    holder      uuid        not null,            -- worker_instance.id
    acquired_at timestamptz not null,
    expires_at  timestamptz not null,
    fence_token bigint      not null default 1 check (fence_token > 0)
);

create index queue_lock_expiry_idx on queue_lock (expires_at);
create index queue_lock_job_idx    on queue_lock (job_id);

alter table queue_lock set (
    autovacuum_vacuum_scale_factor  = 0.02,
    autovacuum_analyze_scale_factor = 0.02,
    autovacuum_vacuum_cost_delay    = 0,
    fillfactor                      = 70
);

create table worker_instance (
    id                uuid        primary key,     -- UUIDv7 minted at process start
    hostname          text        not null,
    pid               int         not null,
    version           text        not null,
    mode              text        not null check (mode in ('run', 'worker')),
    kinds             text[]      not null default '{}'::text[],
    concurrency       int         not null check (concurrency > 0),
    started_at        timestamptz not null,
    last_heartbeat_at timestamptz not null,
    claimed_total     bigint      not null default 0 check (claimed_total >= 0),
    shutting_down     boolean     not null default false
);

create index worker_instance_heartbeat_idx on worker_instance (last_heartbeat_at desc);

create table job_artifact (
    job_id       uuid        not null references job(id) on delete cascade,
    name         text        not null check (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    workspace_id uuid        references workspace(id) on delete cascade,
    content_type text        not null,
    size_bytes   bigint      not null check (size_bytes >= 0),
    storage_key  text        not null,             -- storage/<workspace>/<object>; never user-supplied
    sha256       bytea       not null check (octet_length(sha256) = 32),
    expires_at   timestamptz not null,
    created_at   timestamptz not null default now(),
    primary key (job_id, name)
);

create index job_artifact_expiry_idx on job_artifact (expires_at);
create index job_artifact_ws_idx     on job_artifact (workspace_id, created_at desc);

alter table job_artifact enable row level security;
alter table job_artifact force  row level security;
create policy job_artifact_tenant_or_system on job_artifact
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

create table job_archive (like job including defaults including constraints)
    partition by range (finished_at);

alter table job_archive alter column finished_at set not null;
alter table job_archive add primary key (finished_at, id);
-- LIKE never copies foreign keys, so the erasure path is re-declared explicitly.
alter table job_archive
    add constraint job_archive_workspace_fk
    foreign key (workspace_id) references workspace(id) on delete cascade;

create table job_archive_default partition of job_archive default;

create index job_archive_ws_idx     on job_archive (workspace_id, finished_at desc);
create index job_archive_kind_idx   on job_archive (kind, finished_at desc);
create index job_archive_status_idx on job_archive (status, finished_at desc);

alter table job_archive enable row level security;
alter table job_archive force  row level security;
create policy job_archive_tenant_or_system on job_archive
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('job_archive', 'finished_at', 'timestamptz', 'month', 2, 6,
     'autovacuum_vacuum_insert_scale_factor = 0.02, fillfactor = 100',
     'Insert-only history. 6 months default; overridden per workspace by retention_policy '
     'class job_history, which the retention job applies with row-level deletes inside '
     'partitions it may not yet drop.');

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('queue_lock',
     'Opaque serialisation tokens owned by the runtime; the lock key is a scope string, never tenant content, and no tenant path reads it (slice 60 s11).'),
    ('worker_instance',
     'Instance infrastructure behind /queue/stats; describes processes, not tenants.');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
