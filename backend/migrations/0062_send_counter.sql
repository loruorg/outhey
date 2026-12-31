create table send_counter (
    scope_kind text        not null
        check (scope_kind in ('mailbox','domain','campaign','workspace','provider','recipient_domain')),
    scope_id   text        not null check (length(scope_id) between 1 and 255),
    bucket     timestamptz not null,          -- minute-truncated by the caller
    count      int         not null default 0 check (count >= 0),
    primary key (scope_kind, scope_id, bucket)
) partition by range (bucket);

create table send_counter_default partition of send_counter default;

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('send_counter', 'bucket', 'timestamptz', 'day', 7, 2,
     'autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_cost_delay = 0, fillfactor = 70',
     'Rolling 48h ceiling window. Dropping a partition is O(1); DELETE ... WHERE bucket < x '
     'on an unpartitioned table would generate exactly the dead-tuple storm this workload '
     'cannot afford. Partitions are created 7 days ahead so a stalled maintenance tick '
     'cannot stop sending.');

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('send_counter',
     'Counter windows keyed by an opaque (scope_kind, scope_id) pair. Adding a tenant predicate to the hottest statement in the product buys nothing the TenantCtx-scoped caller does not already guarantee; the row holds a count and no tenant content.');
