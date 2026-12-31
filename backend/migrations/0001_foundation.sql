-- 0001_foundation.sql
-- ---------------------------------------------------------------------------
-- Roles. Idempotent, and skipped with a NOTICE when the migrating role cannot
-- create roles (managed Postgres, or an operator who pre-created them).
-- ---------------------------------------------------------------------------
do $$
begin
    if not (select rolcreaterole or rolsuper from pg_roles where rolname = current_user) then
        raise notice 'outhey: current role cannot CREATE ROLE; expecting outhey_app and '
                     'outhey_analytics_ro to already exist (see docs/self-host/roles.md)';
        return;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'outhey_app') then
        create role outhey_app nologin;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'outhey_analytics_ro') then
        create role outhey_analytics_ro nologin;
    end if;
end
$$;

do $$
begin
    if exists (select 1 from pg_roles where rolname = 'outhey_app') then
        execute 'alter role outhey_app nobypassrls nosuperuser nocreatedb nocreaterole';
    end if;
    if exists (select 1 from pg_roles where rolname = 'outhey_analytics_ro') then
        execute 'alter role outhey_analytics_ro nobypassrls nosuperuser nocreatedb nocreaterole';
    end if;
end
$$;

grant usage on schema public to outhey_app, outhey_analytics_ro;

-- Table privileges are granted per table in each migration (never a blanket
-- GRANT ON ALL TABLES, and never ALTER DEFAULT PRIVILEGES either: both silently
-- include a table that is meant to be append-only). MERGE FIX: this file
-- originally ended with a default-privileges grant of all four verbs, which
-- defeated the SELECT/INSERT-only grants that slices 30, 40, 50 and 60 write for
-- campaign_event, clearance_warning_ack and the ledgers. A missing grant is a
-- loud, immediate failure in development; a silent extra grant is not.
alter default privileges in schema public
    grant usage, select on sequences to outhey_app;

create or replace function tp_current_workspace() returns uuid
    language sql stable parallel safe
as $$
    select nullif(current_setting('app.workspace_id', true), '')::uuid
$$;

create or replace function tp_current_user() returns uuid
    language sql stable parallel safe
as $$
    select nullif(current_setting('app.user_id', true), '')::uuid
$$;

create or replace function tp_current_workspace_group() returns uuid
    language sql stable parallel safe
as $$
    select nullif(current_setting('app.workspace_group_id', true), '')::uuid
$$;

create or replace function tp_actor_kind() returns text
    language sql stable parallel safe
as $$
    select coalesce(nullif(current_setting('app.actor_kind', true), ''), 'none')
$$;

create or replace function tp_is_system() returns boolean
    language sql stable parallel safe
as $$
    select coalesce(nullif(current_setting('app.actor_kind', true), ''), 'none') = 'system'
$$;

-- Hardens a partition created by the maintenance function. RLS is NOT inherited
-- from the partitioned parent: a partition with no RLS of its own is readable
-- directly, under a parent that looks protected. §1.8 check (3) catches it; this
-- function is how the maintenance tick avoids ever creating one.
create or replace function tp_harden_partition(p_partition regclass) returns void
    language plpgsql
as $$
begin
    execute format('alter table %s enable row level security', p_partition::text);
    execute format('alter table %s force  row level security', p_partition::text);
end
$$;

revoke execute on function
    tp_current_workspace(), tp_current_user(), tp_current_workspace_group(),
    tp_actor_kind(), tp_is_system()
    from public;
grant execute on function
    tp_current_workspace(), tp_current_user(), tp_current_workspace_group(),
    tp_actor_kind(), tp_is_system()
    to outhey_app, outhey_analytics_ro;

create or replace function tp_apply_tenant_rls(p_table regclass) returns void
    language plpgsql
as $$
declare
    rel  text := (select c.relname from pg_class c where c.oid = p_table);
begin
    execute format('alter table %s enable row level security', p_table::text);
    execute format('alter table %s force  row level security', p_table::text);
    if not exists (select 1 from pg_policy where polrelid = p_table
                     and polname = rel || '_tenant_isolation') then
        execute format(
            'create policy %I on %s for all to public '
            'using (workspace_id = tp_current_workspace()) '
            'with check (workspace_id = tp_current_workspace())',
            rel || '_tenant_isolation', p_table::text);
    end if;
end
$$;

create or replace function tp_touch_updated_at() returns trigger
    language plpgsql
as $$
begin
    new.updated_at := now();
    return new;
end
$$;

create table rls_exempt_table (
    table_name  text        primary key,
    reason      text        not null,
    registered_at timestamptz not null default now()
);
comment on table rls_exempt_table is
    'Every public table with no workspace_id column must appear here. The CI check in §1.8 fails on '
    'any table that is neither workspace-scoped-with-a-policy nor registered here. Adding a row is a '
    'reviewable diff, which is the point.';
grant select on rls_exempt_table to outhey_app, outhey_analytics_ro;

-- The registry registers itself and the partition registry. A table that exempts
-- others while being invisible to the check would be a hole in the check.
insert into rls_exempt_table (table_name, reason) values
    ('rls_exempt_table',   'Registry of exemptions; instance-wide metadata, no tenant data.'),
    ('partition_registry', 'Partition maintenance metadata; instance-wide, no tenant data.');

create table partition_registry (
    table_name        text        primary key,
    key_column        text        not null,
    key_type          text        not null
        check (key_type in ('timestamptz', 'date')),
    interval_kind     text        not null
        check (interval_kind in ('day', 'month', 'year')),
    create_ahead      int         not null default 3 check (create_ahead between 1 and 400),
    -- MERGE ADDITION: intervals to create *behind* now, for tables that legitimately
    -- receive rows with an older key (inbound mail during an IMAP backfill).
    create_behind     int         not null default 0 check (create_behind between 0 and 24),
    retain_intervals  int                  check (retain_intervals is null or retain_intervals >= 0),
    reloptions        text        not null default '',
    notes             text        not null default '',
    last_maintained_at timestamptz
);

comment on column partition_registry.retain_intervals is
    'NULL means keep forever; the retention job never drops this table''s partitions.';
comment on column partition_registry.reloptions is
    'Storage/autovacuum settings applied to each created partition. PostgreSQL forbids '
    'reloptions on the partitioned parent, so they must be applied per partition.';

create or replace function tp_interval_step(p_kind text, p_n int) returns interval
    language sql immutable parallel safe
as $$
    select case p_kind
             when 'day'   then make_interval(days   => p_n)
             when 'month' then make_interval(months => p_n)
             when 'year'  then make_interval(years  => p_n)
           end
$$;

create or replace function tp_partition_suffix(p_kind text, p_start timestamptz) returns text
    language sql immutable parallel safe
as $$
    select to_char(p_start at time zone 'UTC',
                   case p_kind when 'day' then 'YYYYMMDD'
                               when 'month' then 'YYYYMM'
                               else 'YYYY' end)
$$;

-- Creates missing future partitions and drops expired ones for every registered
-- table. Returns what it did so the caller can log and metric it.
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
begin
    for r in select * from partition_registry order by table_name loop
        if to_regclass(quote_ident(r.table_name)) is null then
            continue;                       -- table not created yet in this migration order
        end if;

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

                -- MERGE FIX: RLS is not inherited by a partition. A partition
                -- created without its own forced RLS is directly readable under a
                -- parent that looks protected (slice 10 §1.8 check 3, and the
                -- defect slice 10 found by executing its own schema). Slice 50's
                -- messaging_ensure_partitions() did this; tp_maintain_partitions()
                -- did not. It does now, for every registered table.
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

                parent := r.table_name; action := 'created'; partition_name := part;
                return next;
            end if;
        end loop;

        -- 2. drop expired partitions. Suffixes are fixed-width and zero-padded,
        --    so a lexicographic comparison is a chronological one.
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
                execute format('drop table if exists %I', child.relname);
                parent := r.table_name; action := 'dropped'; partition_name := child.relname;
                return next;
            end loop;
        end if;

        update partition_registry set last_maintained_at = p_now where table_name = r.table_name;
    end loop;
end
$$;


-- ---------------------------------------------------------------------------
-- MERGE ADDITION. Partitions created *inline by a migration* (every `_default`
-- partition in slice 60, and any partition pre-created by hand) do not go through
-- tp_maintain_partitions() and so never got RLS. A partition with no RLS under an
-- RLS parent is directly readable — slice 10 found this exact defect on its own
-- audit_log_entry default partition, and slice 60 shipped six more. This sweep is
-- idempotent and is called at the end of every migration that creates one.
-- ---------------------------------------------------------------------------
create or replace function tp_harden_all_partitions() returns int
    language plpgsql
as $$
declare
    r record;
    n int := 0;
begin
    for r in
        select child.oid::regclass as child, parent.relname as parent,
               exists (select 1 from pg_attribute a
                        where a.attrelid = child.oid and a.attname = 'workspace_id'
                          and a.attnum > 0 and not a.attisdropped) as has_ws
          from pg_inherits i
          join pg_class parent on parent.oid = i.inhparent
          join pg_class child  on child.oid  = i.inhrelid
         where parent.relrowsecurity
           and (not child.relrowsecurity or not child.relforcerowsecurity)
    loop
        if r.has_ws then
            perform tp_apply_tenant_rls(r.child);
        else
            perform tp_harden_partition(r.child);
        end if;
        if exists (select 1 from pg_roles where rolname = 'outhey_app') then
            execute format('grant select, insert, update, delete on %s to outhey_app', r.child::text);
        end if;
        n := n + 1;
    end loop;
    return n;
end
$$;

revoke execute on function tp_harden_all_partitions() from public;
