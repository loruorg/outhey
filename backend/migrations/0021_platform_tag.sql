-- ---------------------------------------------------------------------------
-- MERGE ADDITION (§4.3 R-2). SPEC §3.2 names `tag` (free-form grouping label on
-- mailboxes and campaigns) but no slice defined it: slice 30 kept
-- `campaign_tag.tag` as text and slice 50 wrote `agent.tag_ids uuid[]` against a
-- table that did not exist. The table lands here; `campaign_tag.tag` keeps its
-- text form for now (slice 30 D-11) and WP-08 promotes it to a FK.
-- ---------------------------------------------------------------------------
create table tag (
    id           uuid        primary key,
    workspace_id uuid        not null references workspace(id) on delete cascade,
    name         text        not null check (length(btrim(name)) between 1 and 40),
    color        text        check (color is null or color ~ '^#[0-9a-fA-F]{6}$'),
    -- What the tag may be attached to. A tag is not a lead_label (SPEC §3.2).
    scope        text        not null default 'any'
        check (scope in ('any','mailbox','campaign','lead')),
    created_by_user_id uuid  references app_user(id) on delete set null,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now()
);

create unique index tag_workspace_name_key on tag (workspace_id, lower(btrim(name)));
create index tag_workspace_scope_idx on tag (workspace_id, scope);

create trigger tag_touch before update on tag
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('tag');
grant select, insert, update, delete on tag to outhey_app;
grant select on tag to outhey_analytics_ro;
