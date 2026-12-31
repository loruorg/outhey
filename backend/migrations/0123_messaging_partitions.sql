-- ---------------------------------------------------------------------------
-- MERGE FIX: slice 50 shipped its own `messaging_ensure_partitions()` /
-- `messaging_expired_partitions()` pair, duplicating the registry-driven
-- maintenance slice 60 built and slice 10 asked to be hoisted into 0001. Two
-- maintenance mechanisms is how one of them stops being run. The messaging
-- tables are registered here instead; `tp_maintain_partitions()` creates them
-- with forced RLS, a tenant policy and the app grant (0001), which is exactly
-- what slice 50's function did by hand.
--
-- `create_behind = 1` preserves slice 50's deliberate one-month-back partition:
-- inbound mail arriving during an IMAP backfill carries an older `occurred_at`.
-- `retain_intervals = 14` is slice 50 §10's 400-day rule expressed in months.
-- ---------------------------------------------------------------------------
insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_behind, create_ahead,
     retain_intervals, reloptions, notes)
values
    ('message', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,
     'autovacuum_vacuum_scale_factor = 0.05, fillfactor = 90',
     'Largest table in the product. 400-day retention by detach/drop (slice 50 §10).'),
    ('message_raw', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,
     '',
     'Bytes are purged in place (raw = NULL, purged_at set) long before the '
     'partition is dropped; the partition follows `message`.'),
    ('message_attachment', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,
     '',
     'Follows `message`.'),
    ('message_event', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,
     'autovacuum_vacuum_scale_factor = 0.05, fillfactor = 90',
     'Counters outlive every artefact they describe, at the same 400-day horizon '
     '(slice 50 §10 rule 1). The analytics rollups derived from it are permanent.');
