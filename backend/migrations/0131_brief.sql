-- ---------------------------------------------------------------------------
-- MERGE ADDITION (§4.3 R-5). SPEC §3.2's `brief` — the reusable workspace
-- knowledge object every AI feature reads. Slice 50 wrote `agent.brief_id` and
-- said plainly "declared but not constrained here; add the FK in the slice that
-- defines brief". This is that slice.
-- ---------------------------------------------------------------------------
create table brief (
    id                uuid        primary key,
    workspace_id      uuid        not null references workspace(id) on delete cascade,
    name              text        not null check (length(btrim(name)) between 1 and 120),
    -- The four fields every AI surface consumes (design-ux-flows §5.1).
    tone              text,
    offer             text,
    audience          text,
    qualifying_criteria text,
    disqualifying_criteria text,
    company_context   text,
    -- Free-form extras the agent may cite; never a place for credentials.
    facts             jsonb       not null default '[]'::jsonb,
    is_default        boolean     not null default false,
    created_by_user_id uuid       references app_user(id) on delete set null,
    updated_by_user_id uuid       references app_user(id) on delete set null,
    archived_at       timestamptz,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now()
);

create unique index brief_workspace_name_key
    on brief (workspace_id, lower(btrim(name))) where archived_at is null;
create unique index brief_one_default_idx
    on brief (workspace_id) where is_default and archived_at is null;

create trigger brief_touch before update on brief
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('brief');
grant select, insert, update, delete on brief to outhey_app;

alter table agent add constraint agent_brief_fkey
    foreign key (brief_id) references brief(id) on delete set null;
alter table agent add constraint agent_refill_segment_fkey
    foreign key (refill_query_id) references segment(id) on delete set null;
