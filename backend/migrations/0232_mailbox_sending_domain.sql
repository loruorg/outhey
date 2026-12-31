-- A mailbox uses DNS evidence for its exact sending host. A parent domain
-- or a tracking host cannot supply that evidence for it.
create function tp_mailbox_host(address text) returns text
    language sql immutable strict parallel safe
as $$
    select lower(rtrim(substring(address from '^[^@]+@([^@]+)$'), '.'))
$$;

create index mailbox_sending_host_idx
    on mailbox (workspace_id, tp_mailbox_host(email)) where deleted_at is null;

create function tp_link_mailbox_domain() returns trigger
    language plpgsql set search_path = pg_catalog, public
as $$
declare
    host text := public.tp_mailbox_host(new.email);
begin
    if new.deleted_at is not null then
        new.domain_id := null;
        return new;
    end if;
    -- The two insert paths can run concurrently. Read the other table after
    -- the first transaction has committed, regardless of which arrived first.
    if tg_op = 'INSERT' then
        perform pg_advisory_xact_lock(hashtextextended(new.workspace_id::text || ':' || host, 232));
    end if;
    select d.id into new.domain_id
      from public.domain d
     where d.workspace_id = new.workspace_id and d.domain = host
       and d.purpose = 'sending' and d.deleted_at is null;
    return new;
end
$$;

create trigger mailbox_sending_domain
    before insert or update of workspace_id, email, domain_id, deleted_at on mailbox
    for each row execute function tp_link_mailbox_domain();

create function tp_link_domain_mailboxes() returns trigger
    language plpgsql set search_path = pg_catalog, public
as $$
begin
    if tg_op = 'UPDATE' and old.purpose = 'sending' and old.deleted_at is null
       and (new.workspace_id, new.domain, new.purpose, new.deleted_at) is distinct from
           (old.workspace_id, old.domain, old.purpose, old.deleted_at) then
        update public.mailbox set domain_id = null
         where workspace_id = old.workspace_id and domain_id = old.id;
    end if;
    if new.deleted_at is null and new.purpose = 'sending' then
        perform pg_advisory_xact_lock(hashtextextended(new.workspace_id::text || ':' || new.domain, 232));
        update public.mailbox set domain_id = new.id
         where workspace_id = new.workspace_id and deleted_at is null
           and public.tp_mailbox_host(email) = new.domain and domain_id is distinct from new.id;
    end if;
    return new;
end
$$;

create trigger domain_sending_mailboxes
    after insert or update of workspace_id, domain, purpose, deleted_at on domain
    for each row execute function tp_link_domain_mailboxes();

-- Both tables force tenant RLS. Use the same scope a connection would have,
-- including when the migration role does not bypass RLS.
do $$
declare
    tenant uuid;
    previous_actor text := current_setting('app.actor_kind', true);
    previous_workspace text := current_setting('app.workspace_id', true);
begin
    perform set_config('app.actor_kind', 'system', true);
    for tenant in select id from workspace loop
        perform set_config('app.workspace_id', tenant::text, true);
        update mailbox m set domain_id = matched.id
          from (
            select b.id as mailbox_id, d.id
              from mailbox b left join domain d
                on d.workspace_id = b.workspace_id and d.domain = tp_mailbox_host(b.email)
               and d.purpose = 'sending' and d.deleted_at is null
             where b.workspace_id = tenant and b.deleted_at is null
          ) matched
         where m.workspace_id = tenant and m.id = matched.mailbox_id
           and m.domain_id is distinct from matched.id;
    end loop;
    perform set_config('app.workspace_id', coalesce(previous_workspace, ''), true);
    perform set_config('app.actor_kind', coalesce(previous_actor, ''), true);
end
$$;
