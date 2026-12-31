-- Run with psql as the owner on a new, migrated test database.
\set ON_ERROR_STOP on
begin;
set local statement_timeout = '60s';
do $$
begin
    if exists (select from workspace) then
        raise exception 'Use an empty test database for the role checks.';
    end if;
end
$$;

insert into app_user (id, email, name) values
    ('019fd56d-ddb5-7864-bc93-52091ad2aeef', 'a@example.test', 'A'),
    ('019fd56d-ddb5-7864-bc93-52091ad2aeee', 'b@example.test', 'B');
insert into workspace (id, name, slug, owner_user_id) values
    ('019fd56d-ddb5-7864-bc93-52091ad2abba', 'A', 'a-check', '019fd56d-ddb5-7864-bc93-52091ad2aeef'),
    ('019fd56d-ddb5-7864-bc93-52091ad2abbb', 'B', 'b-check', '019fd56d-ddb5-7864-bc93-52091ad2aeee');
insert into campaign (id, name, workspace_id) values
    ('019fd56d-ddb5-7864-bc93-52091ad2aaaa', 'A', '019fd56d-ddb5-7864-bc93-52091ad2abba'),
    ('019fd56d-ddb5-7864-bc93-52091ad2aaab', 'B', '019fd56d-ddb5-7864-bc93-52091ad2abbb');

-- A new parent needs partitions even if the scheduler already ran.
create table public.role_check (workspace_id uuid, bucket date) partition by range (bucket);
insert into public.partition_registry (table_name, key_column, key_type, interval_kind, create_ahead, reloptions)
values ('role_check', 'bucket', 'date', 'day', 1, 'fillfactor = 80');

set local session authorization outhey_runtime;
set local app.actor_kind = 'user';
do $$
begin
    if has_schema_privilege(current_user, 'public', 'CREATE')
       or has_table_privilege(current_user, 'partition_registry', 'INSERT,UPDATE,DELETE')
       or has_column_privilege(current_user, 'partition_registry', 'reloptions', 'UPDATE') then
        raise exception 'The API role can change the schema or partition settings.';
    end if;
    if exists (select from campaign) then
        raise exception 'The API can read campaigns without a workspace.';
    end if;
    perform set_config('app.workspace_id', '019fd56d-ddb5-7864-bc93-52091ad2abba', true);
    perform set_config('app.user_id', '019fd56d-ddb5-7864-bc93-52091ad2aeef', true);
    if (select count(*) from workspace) <> 1 or not exists (select from workspace where name = 'A')
       or (select count(*) from campaign) <> 1 or not exists (select from campaign where name = 'A') then
        raise exception 'The user must see only workspace A and its campaign.';
    end if;
    update campaign set name = 'Changed' where name = 'B';
    if found then
        raise exception 'A user in workspace A can edit campaigns in workspace B.';
    end if;
    begin
        insert into campaign (id, name, workspace_id)
        values ('019fd56d-ddb5-7864-bc93-52091ad2aaac', 'C', '019fd56d-ddb5-7864-bc93-52091ad2abbb');
        raise exception 'A user in workspace A can create campaigns in workspace B.';
    exception when insufficient_privilege then null;
    end;
    update partition_registry set retain_intervals = 0 where table_name = 'role_check';
    if found then
        raise exception 'A user can change partition retention.';
    end if;
    begin
        perform from tp_maintain_partitions();
        raise exception 'A user can run partition maintenance.';
    exception when insufficient_privilege then null;
    end;
end
$$;

set local app.actor_kind = 'system';
do $$
declare
    created integer;
begin
    update partition_registry set retain_intervals = 2 where table_name = 'role_check';
    if not found then
        raise exception 'The worker cannot set retention.';
    end if;
    perform from tp_maintain_partitions(now() + interval '2 years');
    select count(*) into created from pg_inherits i join pg_class c on c.oid = i.inhrelid
    where i.inhparent = 'public.role_check'::regclass and c.relrowsecurity and c.relforcerowsecurity
      and exists (select from pg_policy where polrelid = c.oid);
    if created <> 2 or exists (select from partition_registry where last_maintained_at > clock_timestamp()) then
        raise exception 'The worker must create two protected partitions at the database time.';
    end if;
end
$$;
rollback;
