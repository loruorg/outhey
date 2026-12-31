create table scheduler_tick (
    name                 text        primary key
        check (name ~ '^[a-z][a-z0-9_]*$'),
    advisory_lock_objid  int         not null unique check (advisory_lock_objid > 0),
    interval_seconds     int         not null check (interval_seconds between 1 and 86400),
    enabled              boolean     not null default true,
    -- Ticks that only exist when a feature is on. The runtime skips a tick whose
    -- requires_flag is set and whose flag is false; the row still exists so the
    -- operator can see the tick and why it is idle.
    requires_flag        text,
    next_run_at          timestamptz not null default now(),
    last_started_at      timestamptz,
    last_success_at      timestamptz,
    last_duration_ms     int         check (last_duration_ms is null or last_duration_ms >= 0),
    consecutive_failures int         not null default 0 check (consecutive_failures >= 0),
    last_error           jsonb,
    updated_at           timestamptz not null default now()
);

create index scheduler_tick_due_idx on scheduler_tick (next_run_at) where enabled;

insert into scheduler_tick
    (name, advisory_lock_objid, interval_seconds, requires_flag) values
    ('campaign_plan',        1,   60,  null),
    ('queue_reaper',         2,   15,  null),
    ('queue_archive',        3,   60,  null),
    ('partition_maintenance',4, 3600,  null),
    ('analytics_rollup',     5,   30,  null),
    ('usage_close_hour',     6,  300,  null),
    ('stripe_meter_ship',    7,  300,  'TP_BILLING_ENABLED'),
    ('retention_prune',      8, 3600,  null),
    ('webhook_sweep',        9,   60,  null),
    ('report_schedule',     10,   60,  null),
    ('credit_reservation_sweep', 11, 300, null),
    ('billing_reconcile',   12, 86400, 'TP_BILLING_ENABLED'),
    ('protection_evaluate', 13,   60,  null),
    ('warmup_pair',         14, 3600,  null),
    ('notification_digest', 15,  300,  null);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('scheduler_tick',
     'Instance infrastructure: one row per named scheduler tick.');
