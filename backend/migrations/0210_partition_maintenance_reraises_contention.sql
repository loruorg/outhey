-- ---------------------------------------------------------------------------
-- 0210_partition_maintenance_reraises_contention.sql
-- Containment must not eat the errors the retry loop exists to handle.
-- ---------------------------------------------------------------------------
--
-- # The defect this closes (task #85)
--
-- 0209 stopped one wedged DEFAULT partition from aborting maintenance for the
-- whole registry, and that fix is right and stays. It bought the containment
-- with `exception when others`, which is wider than the failure it was written
-- for. `others` also catches `40001` (serialization_failure) and `40P01`
-- (deadlock_detected) — the two conditions `tp_db::tx::transaction` and
-- `scoped_transaction` exist to retry (`DbError::is_retryable_serialization`).
--
-- Caught, they never reach that loop. Measured on a migrator-built database at
-- schema 209 with 0209's function installed: one session opens a REPEATABLE
-- READ snapshot, a second updates a `partition_registry` row and commits, and
-- the first then calls `tp_maintain_partitions()`. The `update
-- partition_registry set last_maintained_at = ...` inside the loop raises a
-- genuine 40001, and this is what the caller is told:
--
--   WARNING:  partition maintenance failed for tp210_ser_probe (partition -):
--             could not serialize access due to concurrent update [40001]
--        parent      | action |  partition_name
--   -----------------+--------+-----------------
--    tp210_ser_probe | failed | tp210_ser_probe
--   === sqlstate seen by the client: 00000 ===
--
-- SQLSTATE **00000**. A transient contention event — the kind that is expected
-- under a concurrent sweep and succeeds on the next attempt — was converted
-- into a *successful* call reporting a permanent `action = 'failed'`. The
-- retry never happens, and `services::retention` writes
-- `retention_run.error = 'partition maintenance failed for …'` for a table that
-- was never actually broken. A containment fix had quietly narrowed retry
-- behaviour.
--
-- # Which conditions actually arise here, measured rather than assumed
--
-- Every statement the function issues, provoked on PG 17.10 on a migrator-built
-- database, and the SQLSTATE it really produces:
--
--   | what happens                                   | sqlstate | condition                  |
--   |------------------------------------------------|----------|----------------------------|
--   | wedged default blocks `create table … partition`| 23514    | check_violation            |
--   | two sweeps race on the same partition name      | 42P07    | duplicate_table            |
--   | a new range overlaps an existing partition      | 42P17    | invalid_object_definition  |
--   | concurrent update of the registry row           | 40001    | serialization_failure      |
--
-- `invalid_table_definition` (42P16) — floated when this task was written — did
-- **not** arise from any of them, so it is not named here. Naming a condition
-- that never fires is how a handler acquires a reputation it has not earned.
-- (`grant … to <role>` against a role that does not exist raises 42704, also
-- measured — but the function guards that statement with a `pg_roles` check, so
-- it cannot reach it. It is written down here and *not* in the table above for
-- the same reason 42P16 is absent.)
--
-- # Why this re-raises rather than narrowing `when others`
--
-- The obvious reading of the task is "catch 23514 and let everything else out".
-- The measurements above are why that would be a worse function. `42P07` is a
-- real race between the hourly sweep and any other maintenance pass: the
-- `if to_regclass(…) is null then create table` guard is not atomic, so two
-- passes can both find the partition missing. Under an allow-list of `23514`
-- alone, that race would once more abort the whole
-- `for r in partition_registry order by table_name` loop — reinstating the exact
-- blast radius 0209 exists to bound, and with it the timer on the `message*`
-- tables, which have no default partition to absorb an insert once maintenance
-- stops running ahead of the clock.
--
-- So the handlers are ordered instead, which is the same statement made the
-- other way round: the conditions that mean "try again" are named and re-raised
-- first, and containment keeps everything that is left. PL/pgSQL evaluates
-- handlers in order, so `when serialization_failure or deadlock_detected` wins
-- over the `when others` below it.
--
-- The distinction is not stylistic. 23514/42P07/42P17/42704 are all states that
-- will fail identically on the next attempt — retrying them is a spin, and
-- reporting them per table is the only useful thing to do. 40001/40P01 are
-- states that exist *because* something else was in the way, and the caller
-- already knows how to wait and retry the whole transaction. Handing those to
-- the wrong owner is the bug.
--
-- Everything else about 0209 is deliberately unchanged: the per-table block,
-- the buffered `acts`/`names` flush (an exception block is a subtransaction and
-- rolls back its DDL, but `return next` rows survive it — reporting as the work
-- happened would claim `dropped` for partitions that still exist), the
-- deliberate non-advance of `last_maintained_at`, and the `raise warning` that
-- covers registered tables no retention class asks about.
--
-- A re-raised 40001 does abort the outer transaction, so the tables that had
-- already been maintained in that pass are rolled back with it. That is
-- correct: `transaction`/`scoped_transaction` will run the whole pass again,
-- and a pass that half-happened is not a state anything here wants to record.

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
    '(task #85).';
