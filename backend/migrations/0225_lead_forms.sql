create table lead_form (
    id uuid primary key,
    public_id uuid not null unique,
    workspace_id uuid not null references workspace(id) on delete cascade,
    revision integer not null default 1 check (revision > 0),
    published boolean not null,
    content jsonb not null check (jsonb_typeof(content) = 'object'),
    lead_count bigint not null default 0 check (lead_count >= 0),
    last_lead_at timestamptz,
    updated_at timestamptz not null default now()
);
create index lead_form_workspace on lead_form (workspace_id, updated_at desc, id);
select tp_apply_tenant_rls('lead_form');
-- An anonymous link can resolve a published form before the workspace is known.
-- Writes always require a matching workspace, including for the system actor.
create policy lead_form_public_lookup on lead_form for select to outhey_app
    using (published and tp_is_system() and tp_current_workspace() is null);
grant select, insert, update, delete on lead_form to outhey_app;

-- The consent text must match the version the visitor saw. Lock the form in
-- the lead transaction so a concurrent edit or pause cannot change that text.
create function tp_capture_form_consent() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
declare
    disclosure text;
begin
    update public.lead_form f
       set lead_count = f.lead_count + 1, last_lead_at = new.created_at
     where f.workspace_id = new.workspace_id
       and f.public_id = split_part(new.source_ref, ':', 2)::uuid
       and f.revision = split_part(new.source_ref, ':', 3)::integer
       and f.published
       and exists (
           select 1 from public.workspace w
            where w.id = f.workspace_id and w.suspended_at is null
              and w.deleted_at is null and w.scheduled_deletion_at is null
       )
    returning (f.content->>'title') || ' / ' || (f.content->>'consent') into disclosure;
    if disclosure is null then
        raise exception using errcode = '23514', constraint = 'lead_form_closed',
            message = 'The form changed or closed.';
    end if;
    new.consent_basis := 'express';
    new.consent_source := disclosure;
    new.consent_obtained_at := new.created_at;
    return new;
end
$$;
revoke execute on function tp_capture_form_consent() from public;
create trigger lead_form_consent before insert on lead
    for each row when (new.source_kind = 'website_visitor' and new.source_ref like 'form:%')
    execute function tp_capture_form_consent();
