create table usage_metric (
    key         text    primary key check (key ~ '^[a-z][a-z0-9_]*$'),
    shape       text    not null check (shape in ('event','level')),
    billable    boolean not null default false,
    enforcement text    not null default 'none'
        check (enforcement in ('none','soft','hard','abuse_ceiling','rate_limit')),
    unit        text    not null,
    description text    not null
);

insert into usage_metric (key, shape, billable, enforcement, unit, description) values
 ('emails_sent',           'event', true,  'soft',          'email',
  'Incremented on successful SMTP handoff, not on enqueue. Warmup is excluded.'),
 ('emails_warmup',         'event', false, 'none',          'email',
  'Tracked separately for analytics and to prove warmup exclusion. Never billed.'),
 ('contacts_stored',       'level', true,  'hard',          'contact',
  'Billed on period peak, not end-of-period, from a daily max.'),
 ('mailboxes_connected',   'level', false, 'abuse_ceiling', 'mailbox',
  'Category norm is unlimited. The ceiling catches credential-stuffing patterns only.'),
 ('verification_credits',  'event', true,  'hard',          'credit',
  'Real vendor spend. Reserve-then-commit.'),
 ('enrichment_credits',    'event', true,  'hard',          'credit', 'Real vendor spend.'),
 ('ai_credits',            'event', true,  'hard',          'credit',
  'Real inference spend. model / prompt_tokens / completion_tokens recorded alongside the debit.'),
 ('placement_tests',       'event', true,  'hard',          'test',   'Real seed-inbox cost.'),
 ('workspaces_active',     'level', true,  'hard',          'workspace', ''),
 ('seats_active',          'level', false, 'none',          'seat',
  'Deliberately unbilled. Tracked for the account overview only.'),
 ('api_requests',          'event', false, 'rate_limit',    'request',
  'Not a billing axis. Rate limited only.');

-- Hot path. One row per (workspace, metric, hour, shard). Sharding by the worker's
-- id spreads the write across 16 rows so concurrent workers do not serialise on one.
create table usage_bucket (
    workspace_id uuid        not null,
    metric       text        not null references usage_metric(key) on delete restrict,
    bucket_hour  timestamptz not null,
    shard        smallint    not null check (shard between 0 and 15),
    count        bigint      not null default 0 check (count >= 0),
    primary key (workspace_id, metric, bucket_hour, shard)
) partition by range (bucket_hour);

create table usage_bucket_default partition of usage_bucket default;

create index usage_bucket_ws_idx on usage_bucket (workspace_id, bucket_hour desc);

alter table usage_bucket enable row level security;
alter table usage_bucket force  row level security;
create policy usage_bucket_tenant on usage_bucket
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('usage_bucket', 'bucket_hour', 'timestamptz', 'month', 3, 14,
     'fillfactor = 70, autovacuum_vacuum_scale_factor = 0.05',
     '14 months (>400 days) so a full annual billing period plus a dispute window is '
     'always recomputable from raw buckets.');

-- Read path for enforcement. One indexed single-row read; the request path never
-- calls Stripe and never sums buckets.
create table usage_period (
    workspace_id uuid        not null references workspace(id) on delete cascade,
    metric       text        not null references usage_metric(key) on delete restrict,
    period_start timestamptz not null,
    period_end   timestamptz not null,
    total        bigint      not null default 0 check (total >= 0),
    peak         bigint      not null default 0 check (peak  >= 0),
    updated_at   timestamptz not null default now(),
    primary key (workspace_id, metric, period_start),
    constraint usage_period_range check (period_end > period_start)
);

alter table usage_period set (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.05);

alter table usage_period enable row level security;
alter table usage_period force  row level security;
create policy usage_period_tenant on usage_period
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- Level metrics sampled daily, so `peak` can be derived without billing a transient
-- import spike (research-pricing §5.1: bill on period peak, from a daily max).
create table usage_daily_level (
    workspace_id uuid        not null references workspace(id) on delete cascade,
    metric       text        not null references usage_metric(key) on delete restrict,
    day          date        not null,
    max_value    bigint      not null check (max_value >= 0),
    last_value   bigint      not null check (last_value >= 0),
    sampled_at   timestamptz not null,
    primary key (workspace_id, metric, day)
);

alter table usage_daily_level enable row level security;
alter table usage_daily_level force  row level security;
create policy usage_daily_level_tenant on usage_daily_level
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('usage_metric',
     'Published metering catalogue, identical for every tenant.');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
