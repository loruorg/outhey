create table analytics_watermark (
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    source             text        not null check (source in ('message_event')),
    -- MERGE FIX: slice 50 owns message_event and gives it a UUIDv7 id, not a
    -- bigint identity (SPEC §3.1, §7.26). Slice 60 anticipated this in R-2: the
    -- watermark becomes the composite (occurred_at, id). UUIDv7 is time-ordered,
    -- so the pair is still monotonic for a single writer, and the rollup reads
    --   WHERE (occurred_at, id) > (last_source_occurred_at, last_source_id)
    -- which is an index-ordered scan on the partitioned parent.
    last_source_occurred_at timestamptz not null default '-infinity',
    last_source_id     uuid,
    last_success_at    timestamptz,
    last_lag_seconds   int         check (last_lag_seconds is null or last_lag_seconds >= 0),
    batches            bigint      not null default 0 check (batches >= 0),
    rows_processed     bigint      not null default 0 check (rows_processed >= 0),
    last_error         jsonb,
    updated_at         timestamptz not null default now(),
    primary key (workspace_id, source)
);

alter table analytics_watermark set (fillfactor = 70);

alter table analytics_watermark enable row level security;
alter table analytics_watermark force  row level security;
create policy analytics_watermark_tenant on analytics_watermark
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- Late events (DSNs, provider callbacks) carry an older occurred_at but a newer id.
-- They land in the correct day bucket; this table tells the coarse pass which days
-- to recompute, and drives the `backfilled` badge in the UI.
create table rollup_dirty_day (
    workspace_id uuid        not null references workspace(id) on delete cascade,
    day          date        not null,
    marked_at    timestamptz not null default now(),
    processed_at timestamptz,
    reason       text        not null default 'late_event'
        check (reason in ('late_event','backfill','repair','manual')),
    primary key (workspace_id, day)
);

create index rollup_dirty_pending_idx on rollup_dirty_day (workspace_id, day)
    where processed_at is null;

alter table rollup_dirty_day set (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.05);

alter table rollup_dirty_day enable row level security;
alter table rollup_dirty_day force  row level security;
create policy rollup_dirty_day_tenant on rollup_dirty_day
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

create table metric (
    key             text        primary key check (key ~ '^[a-z][a-z0-9_]*$'),
    title           text        not null,
    unit            text        not null check (unit in ('count','rate','currency_cents','seconds')),
    numerator       text        not null,
    denominator     text,                              -- NULL for a count metric
    window_rule     text        not null,
    sample_floor    int         not null default 0 check (sample_floor >= 0),
    caveat          text,                              -- rendered inline wherever the metric appears
    reliability     text        not null default 'high'
        check (reliability in ('high','medium','low')),
    headline_allowed boolean    not null default true,
    registry_version int        not null default 1 check (registry_version > 0),
    -- sha256 over (key, numerator, denominator, window_rule, sample_floor, unit).
    -- Recomputed by migration; every export embeds it.
    definition_hash bytea       not null check (octet_length(definition_hash) = 32),
    updated_at      timestamptz not null default now()
);

create table analytics_view (
    id           uuid        primary key,
    workspace_id uuid        not null references workspace(id) on delete cascade,
    name         text        not null check (length(name) between 1 and 120),
    scope        text        not null
        check (scope in ('overview','campaign','mailbox','deliverability','inbox','agency')),
    -- The URL's full state: range preset, filters, accounting mode, visible metrics.
    view_state   jsonb       not null,
    shared       boolean     not null default false,
    created_by   uuid        references app_user(id) on delete set null,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    unique (workspace_id, name)
);

create index analytics_saved_view_ws_idx on analytics_view (workspace_id, updated_at desc);

alter table analytics_view enable row level security;
alter table analytics_view force  row level security;
create policy analytics_saved_view_tenant on analytics_view
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('metric',
     'The published metric registry: identical for every tenant and readable by the analytics role. Every export carries its definition hash.');
