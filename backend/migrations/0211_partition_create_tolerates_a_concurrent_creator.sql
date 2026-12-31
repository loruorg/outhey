-- ---------------------------------------------------------------------------
-- 0211_partition_create_tolerates_a_concurrent_creator.sql
-- The check-then-create in partition maintenance, narrowed by one keyword —
-- and an honest note about the window it does not close.
-- ---------------------------------------------------------------------------
--
-- # The window
--
-- `tp_maintain_partitions` asks whether a partition exists and then creates it,
-- with nothing holding the answer still in between (0210, the `if
-- to_regclass(quote_ident(part)) is null then` guard and the `create table %I
-- partition of %I` five lines below it). Two concurrent invocations can both
-- see NULL; the loser gets `42P07 duplicate_table`.
--
-- # Severity: higher than "needs direct invocation", and measured from 0061
--
-- The obvious reading is that this cannot happen on a schedule, because
-- `retention_prune` is a lock-guarded tick. It is — and it is not the only tick
-- that calls this function. `0061_queue_scheduler_tick.sql` seeds *two* ticks
-- that reach `tp_maintain_partitions`, under two **different** advisory lock
-- objids, both hourly:
--
--   ('partition_maintenance', 4, 3600, null)   -- scheduler/tick.rs:508
--                                              -- -> tp_db::queue::maintain_partitions
--                                              --    (queue/archive.rs:124)
--   ('retention_prune',       8, 3600, null)   -- jobs/retention.rs:51
--                                              -- -> services::retention
--                                              --    ::drop_expired_partitions
--
-- An advisory lock excludes the *same* objid. 4 and 8 do not exclude each
-- other, so the two scheduled ticks may run this function at the same instant —
-- and being on the same hourly period, they are more likely to than not. This
-- is a race two scheduled jobs can lose, not one that needs a hand on a psql
-- prompt.
--
-- It stays low-consequence because `when others` contains it: the loser reports
-- `action = 'failed'` for that one table and the winner's partition exists
-- either way. What it costs is a spurious `failed` — and, through
-- `services::retention`, a `retention_run.error` about a table that is fine.
-- Exactly the class of false alarm 0210 removed for 40001/40P01.
--
-- # What `if not exists` does, measured on this PostgreSQL, both orderings
--
-- PostgreSQL 17.10 (`postgres:17-alpine`, migrator-built database on this
-- machine). Two orderings, because only one of them is the race:
--
-- 1. **The creator already committed.** `create table if not exists … partition
--    of` does not raise:
--
--      NOTICE:  42P07: relation "par_p1" already exists, skipping
--      LOCATION:  transformCreateStmt, parse_utilcmd.c:207
--      CREATE TABLE
--
--    It matches on relation *name* only — a second call with different bounds
--    is skipped just the same. That is not a weakening: the `to_regclass` guard
--    it sits behind matches on name only too, so this is the same question,
--    asked closer to the act.
--
-- 2. **The creator is still in flight.** Session 1 creates and holds its
--    transaction open; session 2 runs the same `create table if not exists`
--    one second later. It still raises, 3 runs out of 3:
--
--      ERROR:  42P07: relation "par_p1" already exists
--      LOCATION:  heap_create_with_catalog, heap.c:1174
--
--    A different site from case 1 — past the parser's `IF NOT EXISTS` check,
--    inside catalogue creation.
--
-- **So this narrows the window; it does not close it.** The claim "IF NOT
-- EXISTS makes the check atomic" is true of case 1 and false of case 2, and
-- case 2 is the concurrent one. What is removed is the wider and likelier
-- ordering — the other pass committed at any point between this pass's
-- `to_regclass` and its `create`, which is a window spanning several catalogue
-- lookups and, for a workspace-scoped parent, an `alter table` and a
-- `create policy`. What remains is the true overlap: both passes inside
-- `heap_create_with_catalog` for the same name at once. That one is still
-- `42P07` and is still contained per table by `when others`, which is why this
-- migration does not pretend to have retired the handler's job.
--
-- Closing case 2 as well would take a lock the two passes could agree on —
-- `pg_advisory_xact_lock` over the partition name — which puts a new lock
-- inside a function that already holds registry row locks and does DDL. That is
-- a heavier change than the defect justifies, and it is not made here.
--
-- # What is deliberately unchanged
--
-- Everything else 0209 and 0210 exist for. The per-table block, the buffered
-- `acts`/`names` flush, the deliberate non-advance of `last_maintained_at`, the
-- `raise warning`, and — load-bearing — the handler order: `when
-- serialization_failure or deadlock_detected then raise;` stays **above** `when
-- others`, so the two conditions the retry loop owns still reach it.
-- `tests/retention_wedged_default_partition.rs` and
-- `tests/retention_contention_reaches_the_sweep.rs` assert both directions
-- against this function.
--
-- One consequence worth naming: in case 1 the loser now skips the `create` and
-- goes on to apply RLS, grants and reloptions to the partition the winner made,
-- then reports `action = 'created'` for it. The helpers are idempotent —
-- `tp_apply_tenant_rls` guards its `create policy` with a `pg_policy` lookup
-- (0001:102), `tp_harden_partition` only issues `enable`/`force`, and `grant` is
-- idempotent — so the state is right and the report is one word optimistic:
-- "created" where "was created, by someone" would be exact. Nothing counts that
-- word. `services::retention` reads only `dropped` and `failed`
-- (retention.rs:886), so no `retention_run` number moves.

create or replace function tp_maintain_partitions(p_now timestamptz default now())
returns table (parent text, action text, partition_name text)
language plpgsql
as $$
declare
    r          record;
    child      record;
    i          int;
    b          timestamptz;
    e          timestamptz;
    part       text;
    lo         text;
    hi         text;
    cutoff     timestamptz;
    cutoff_sfx text;
    acts       text[];
    names      text[];
    k          int;
begin
    for r in select * from partition_registry order by table_name loop
        if to_regclass(quote_ident(r.table_name)) is null then
            continue;                       -- table not created yet in this migration order
        end if;

        -- One block per registered table. `part` is carried out of the block by
        -- the handler so the report can name the partition that failed rather
        -- than only the table it belongs to; `acts`/`names` buffer this table's
        -- report until the block has actually survived (see the header).
        part  := null;
        acts  := '{}';
        names := '{}';
        begin
            -- 1. create the current interval and `create_ahead` future ones
            for i in -r.create_behind .. r.create_ahead loop
                b := (date_trunc(r.interval_kind, (p_now at time zone 'UTC')) at time zone 'UTC')
                     + tp_interval_step(r.interval_kind, i);
                e := b + tp_interval_step(r.interval_kind, 1);
                part := r.table_name || '_p' || tp_partition_suffix(r.interval_kind, b);

                if to_regclass(quote_ident(part)) is null then
                    if r.key_type = 'date' then
                        lo := to_char(b at time zone 'UTC', 'YYYY-MM-DD');
                        hi := to_char(e at time zone 'UTC', 'YYYY-MM-DD');
                    else
                        lo := to_char(b at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') || '+00';
                        hi := to_char(e at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') || '+00';
                    end if;

                    -- `if not exists`: the same question the `to_regclass`
                    -- guard above asks, asked at the moment of creation
                    -- instead of several statements earlier. A pass that
                    -- committed this partition in between is now a NOTICE
                    -- rather than a `42P07` that costs this table its whole
                    -- maintenance. A pass creating it *right now* still
                    -- raises 42P07 (header, case 2) and is still contained
                    -- below.
                    execute format('create table if not exists %I partition of %I for values from (%L) to (%L)',
                                   part, r.table_name, lo, hi);
                    if r.reloptions <> '' then
                        execute format('alter table %I set (%s)', part, r.reloptions);
                    end if;

                    -- RLS is not inherited by a partition. A partition created
                    -- without its own forced RLS is directly readable under a
                    -- parent that looks protected (slice 10 §1.8 check 3).
                    if exists (select 1 from pg_attribute a
                                where a.attrelid = to_regclass(quote_ident(r.table_name))
                                  and a.attname = 'workspace_id'
                                  and a.attnum > 0 and not a.attisdropped) then
                        perform tp_apply_tenant_rls(part::regclass);
                    elsif (select c.relrowsecurity from pg_class c
                            where c.oid = to_regclass(quote_ident(r.table_name))) then
                        perform tp_harden_partition(part::regclass);
                    end if;
                    if exists (select 1 from pg_roles where rolname = 'outhey_app') then
                        execute format('grant select, insert, update, delete on %I to outhey_app', part);
                    end if;

                    acts := acts || 'created'::text; names := names || part::text;
                end if;
            end loop;

            -- 2. drop expired partitions. Suffixes are fixed-width and
            --    zero-padded, so a lexicographic comparison is a chronological
            --    one.
            part := null;
            if r.retain_intervals is not null then
                cutoff := (date_trunc(r.interval_kind, (p_now at time zone 'UTC')) at time zone 'UTC')
                          - tp_interval_step(r.interval_kind, r.retain_intervals);
                cutoff_sfx := r.table_name || '_p' || tp_partition_suffix(r.interval_kind, cutoff);

                for child in
                    select c.relname
                      from pg_inherits inh
                      join pg_class c on c.oid = inh.inhrelid
                     where inh.inhparent = to_regclass(quote_ident(r.table_name))
                       and c.relname <> r.table_name || '_default'
                       and c.relname <  cutoff_sfx
                     order by c.relname
                loop
                    part := child.relname;
                    execute format('drop table if exists %I', child.relname);
                    acts := acts || 'dropped'::text; names := names || child.relname::text;
                end loop;
            end if;

            update partition_registry set last_maintained_at = p_now where table_name = r.table_name;

            -- Survived. Only now is any of it true, so only now is it reported.
            for k in 1 .. coalesce(array_length(acts, 1), 0) loop
                parent := r.table_name; action := acts[k]; partition_name := names[k];
                return next;
            end loop;
        exception
            -- Contention, not damage. These two say "something else was holding
            -- what this needed"; the next attempt is expected to succeed, and
            -- `tp_db::tx::{transaction, scoped_transaction}` already retry them
            -- (`DbError::is_retryable_serialization`). Recording one as a
            -- permanent `action = 'failed'` — which is what 0209's bare
            -- `when others` did — retires a retry that would have worked and
            -- writes a `retention_run.error` about a table that is fine.
            --
            -- This handler must stay ABOVE `when others`: PL/pgSQL takes the
            -- first matching one.
            when serialization_failure or deadlock_detected then
                raise;

            when others then
                -- `last_maintained_at` is deliberately NOT advanced: the table
                -- did not get maintained, and a stale timestamp is how an
                -- operator sees that from the registry alone.
                --
                -- The warning is not redundant with the returned row.
                -- `services::retention` reads `failed` and surfaces it, but it
                -- only asks about its own class's table — a wedge on a
                -- registered table that is not a retention target
                -- (`audit_log_entry`, `message`, `provider_call`, …) would be
                -- reported to nobody. The warning is what covers those, and it
                -- reaches the server log whatever the caller does with the
                -- result set.
                raise warning 'partition maintenance failed for % (partition %): % [%]',
                    r.table_name, coalesce(part, '-'), sqlerrm, sqlstate;
                parent := r.table_name;
                action := 'failed';
                partition_name := coalesce(part, r.table_name);
                return next;
        end;
    end loop;
end
$$;

comment on function tp_maintain_partitions(timestamptz) is
    'Creates missing partitions and drops expired ones for every registered table. '
    'Per-table failures are isolated: they come back as action = ''failed'' and are '
    'raised as warnings, so one table with a wedged default partition cannot stop '
    'maintenance for the rest of the instance (task #83). Serialization failures and '
    'deadlocks are re-raised instead, so the retry-aware caller still sees them '
    '(task #85). Partition creation is `if not exists`, so a pass that lost the '
    'check-then-create race to an already-committed creator skips instead of '
    'failing; two passes creating the same name simultaneously still raise 42P07 '
    'and are still contained per table.';
