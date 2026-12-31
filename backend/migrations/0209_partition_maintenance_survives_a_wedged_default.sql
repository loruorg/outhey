-- ---------------------------------------------------------------------------
-- 0209_partition_maintenance_survives_a_wedged_default.sql
-- One table with a blocked default partition may not stop partition
-- maintenance for the whole instance.
-- ---------------------------------------------------------------------------
--
-- # The defect this closes (task #83)
--
-- The retention sweep died with `Db(Check { constraint: "unknown" })` on any
-- database that had accumulated data, and passed on a freshly migrated one.
-- Both observations were true; the difference was one row.
--
-- `tp_maintain_partitions()` (0001) creates the partitions in
-- `[now - create_behind, now + create_ahead]` for every registered table. A row
-- whose key falls outside that window does not fail — it lands in the table's
-- DEFAULT partition, which exists precisely so that an out-of-window insert is
-- not an outage. That is the safety valve working.
--
-- The valve has a barb. Once a row is sitting in `<table>_default`, PostgreSQL
-- will refuse to create the partition that would have to contain it, because
-- creating it silently changes which relation that row belongs to:
--
--   ERROR:  23514: updated partition constraint for default partition
--           "event_default" would be violated by some row
--   CONTEXT: SQL statement "create table event_p202701 partition of event
--            for values from ('2027-01-01 00:00:00+00') to ('2027-02-01 …')"
--            PL/pgSQL function tp_maintain_partitions(timestamp with time zone)
--            line 35 at EXECUTE
--   LOCATION: check_default_partition_contents, partbounds.c:3385
--
-- Measured, on a migrator-built database at schema 208: insert one `event` row
-- dated past `create_ahead`, then call `tp_maintain_partitions()` with a clock
-- far enough forward that the creation window reaches it. That is exactly what
-- a test suite with mock clocks does to a shared database, and exactly what
-- clock skew or a back-dated import does to a production one.
--
-- **The guard is right and the sweep was wrong.** PostgreSQL is refusing to
-- move a committed row between relations behind the caller's back; that refusal
-- is a data-integrity control and this migration does not touch it. What was
-- wrong is the blast radius. `tp_maintain_partitions()` iterates the registry
-- in one uninterrupted loop with no exception handling, so the *first* table
-- whose default partition is wedged aborts the function — and with it every
-- table that sorts after it. The consequences compound:
--
--   * `services::retention::drop_expired_partitions` calls this function, so
--     the whole hourly retention sweep fails. Nothing is pruned, for anybody,
--     and the deletion promise quietly stops being kept — the failure mode
--     task #78 is about.
--   * No partition is created *ahead* for any table after the wedged one.
--     `message`, `message_attachment`, `message_event` and `message_raw` have
--     no default partition at all, so when wall-clock time passes their last
--     created partition, inserts start failing outright. A single stray
--     future-dated `event` row is therefore on a timer to become a write
--     outage in the messaging path.
--
-- # What this changes, and what it deliberately does not
--
-- Each registered table's maintenance now runs in its own block. A failure is
-- reported as an `action = 'failed'` row naming the partition that could not be
-- created, and re-announced with `raise warning` so it reaches the server log
-- even when the caller discards the result set. The loop then carries on to the
-- next table. One wedged default costs exactly the table it is on.
--
-- It does **not** evacuate the default partition. The obvious repair — move the
-- offending rows out, create the partition, move them back — cannot be done
-- generically here, and the reason is not squeamishness:
-- `audit_log_entry_default` carries `audit_log_entry_append_only`, a
-- `BEFORE DELETE` trigger that raises 42501 on any delete (0011). A helper that
-- silently relocated rows would either break on the audit log or have to be
-- taught to disable an integrity control to get its job done, and partition
-- maintenance is not the place to earn that privilege. Draining a wedged
-- default is an operator action, taken deliberately, on a named table.
--
-- The signature is unchanged, so `select … from tp_maintain_partitions($1)
-- where parent = $2 and action = 'dropped'` keeps meaning what it meant.
--
-- # Why the per-table rows are buffered rather than returned as they happen
--
-- A PL/pgSQL exception block is a subtransaction, so catching an error rolls
-- back the DDL the block had already done. `return next` is **not** rolled back
-- with it — measured:
--
--   create function f() returns table(a text, b text) … begin
--     begin
--       a := 'first';  return next;
--       a := 'second'; return next;
--       raise exception 'boom';
--     exception when others then a := 'handler'; return next; end;
--   end
--   -- returns: first, second, handler
--
-- Emitting rows as the work happened would therefore report `created` for
-- partitions that no longer exist and — worse — `dropped` for partitions that
-- are still there, because `services::retention` counts those rows straight
-- into `retention_run.partitions_dropped`. That is a retention record claiming
-- deletions it did not perform, which is the one thing this table must never
-- do. So each table's rows are accumulated and only flushed once its block has
-- survived to the end.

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

                    execute format('create table %I partition of %I for values from (%L) to (%L)',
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
        exception when others then
            -- `last_maintained_at` is deliberately NOT advanced: the table did
            -- not get maintained, and a stale timestamp is how an operator sees
            -- that from the registry alone.
            --
            -- The warning is not redundant with the returned row.
            -- `services::retention` reads `failed` and surfaces it, but it only
            -- asks about its own class's table — a wedge on a registered table
            -- that is not a retention target (`audit_log_entry`, `message`,
            -- `provider_call`, …) would be reported to nobody. The warning is
            -- what covers those, and it reaches the server log whatever the
            -- caller does with the result set.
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
    'maintenance for the rest of the instance (task #83).';
