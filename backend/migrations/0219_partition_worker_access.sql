-- Only the owner can choose which tables to maintain and how to store them.
revoke insert, update, delete on public.partition_registry from outhey_app;
grant update (retain_intervals) on public.partition_registry to outhey_app;
alter table public.partition_registry enable row level security;
create policy partition_registry_read on public.partition_registry
    for select to outhey_app using (true);
create policy partition_registry_retention on public.partition_registry
    for update to outhey_app using (public.tp_is_system()) with check (public.tp_is_system());

-- The worker has no CREATE privilege on public. Run this operation as the
-- owner, with the catalog implicitly first and temporary objects last.
create or replace function public.tp_maintain_partitions(p_now timestamptz default now())
returns table (parent text, action text, partition_name text)
language plpgsql security definer
set search_path = public, pg_temp
set time zone 'UTC'
as $$
declare
    r           record;
    child       record;
    setting     text;
    parent_id   regclass;
    part_id     regclass;
    b           timestamptz;
    e           timestamptz;
    part        text;
    lo          text;
    hi          text;
    cutoff      timestamptz;
    cutoff_sfx  text;
    acts        text[];
    names       text[];
begin
    -- The owner can prepare future partitions. A worker cannot advance the
    -- retention clock, even if its host clock is wrong.
    if session_user <> current_user or current_setting('role') not in ('none', current_user) then
        if not public.tp_is_system() then
            raise insufficient_privilege using message = 'Partition maintenance requires a system job.';
        end if;
        p_now := statement_timestamp();
    end if;

    for r in select * from public.partition_registry order by table_name loop
        parent_id := to_regclass(format('public.%I', r.table_name));
        if parent_id is null then
            continue;
        end if;
        part := null;
        acts := '{}';
        names := '{}';
        begin
            for i in -r.create_behind .. r.create_ahead loop
                b := date_trunc(r.interval_kind, p_now) + public.tp_interval_step(r.interval_kind, i);
                e := b + public.tp_interval_step(r.interval_kind, 1);
                part := r.table_name || '_p' || public.tp_partition_suffix(r.interval_kind, b);
                if to_regclass(format('public.%I', part)) is not null then
                    continue;
                end if;

                if r.key_type = 'date' then
                    lo := to_char(b, 'YYYY-MM-DD');
                    hi := to_char(e, 'YYYY-MM-DD');
                else
                    lo := to_char(b, 'YYYY-MM-DD HH24:MI:SS') || '+00';
                    hi := to_char(e, 'YYYY-MM-DD HH24:MI:SS') || '+00';
                end if;
                execute format('create table if not exists %I partition of %I for values from (%L) to (%L)',
                               part, r.table_name, lo, hi);
                part_id := format('public.%I', part)::regclass;

                -- An option in the registry must never become SQL source.
                foreach setting in array string_to_array(r.reloptions, ',') loop
                    execute format('alter table public.%I set (%I = %L)', part,
                                   btrim(split_part(setting, '=', 1)), btrim(split_part(setting, '=', 2)));
                end loop;

                -- PostgreSQL does not copy row policies to a new partition.
                if exists (select from pg_attribute
                            where attrelid = parent_id and attname = 'workspace_id'
                              and attnum > 0 and not attisdropped) then
                    perform public.tp_apply_tenant_rls(part_id);
                elsif (select relrowsecurity from pg_class where oid = parent_id) then
                    perform public.tp_harden_partition(part_id);
                end if;
                execute format('grant select, insert, update, delete on public.%I to outhey_app', part);
                acts := acts || 'created'::text;
                names := names || part;
            end loop;

            part := null;
            if r.retain_intervals is not null then
                cutoff := date_trunc(r.interval_kind, p_now)
                          - public.tp_interval_step(r.interval_kind, r.retain_intervals);
                cutoff_sfx := r.table_name || '_p' || public.tp_partition_suffix(r.interval_kind, cutoff);
                for child in
                    select c.relname
                      from pg_inherits inh join pg_class c on c.oid = inh.inhrelid
                     where inh.inhparent = parent_id and c.relnamespace = 'public'::regnamespace
                       and c.relname <> r.table_name || '_default' and c.relname < cutoff_sfx
                     order by c.relname
                loop
                    part := child.relname;
                    execute format('drop table if exists public.%I', part);
                    acts := acts || 'dropped'::text;
                    names := names || part;
                end loop;
            end if;
            update public.partition_registry set last_maintained_at = p_now where table_name = r.table_name;

            -- A rolled-back table must never report a successful action.
            for k in 1 .. cardinality(acts) loop
                parent := r.table_name;
                action := acts[k];
                partition_name := names[k];
                return next;
            end loop;
        exception
            when serialization_failure or deadlock_detected then
                raise;
            when others then
                raise warning 'Partition maintenance failed for % (partition %) [%]',
                    r.table_name, coalesce(part, '-'), sqlstate;
                parent := r.table_name;
                action := 'failed';
                partition_name := coalesce(part, r.table_name);
                return next;
        end;
    end loop;
end
$$;

revoke all on function public.tp_maintain_partitions(timestamptz) from public;
grant execute on function public.tp_maintain_partitions(timestamptz) to outhey_app;
