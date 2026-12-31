create table webhook_event_type (
    name              text        primary key check (name ~ '^[a-z][a-z0-9_]*$'),
    category          text        not null
        check (category in ('sending','lead_status','campaign','lead_lifecycle','mailbox',
                            'deliverability','crm','agent','system','billing')),
    description       text        not null,
    payload_schema_ref text       not null,     -- $ref into the generated OpenAPI components
    since_version     text        not null default '1.0',
    -- True for lead_<custom_label_slug>. The row is created when the label is created
    -- and its `name` is never updated afterwards.
    is_custom_label   boolean     not null default false,
    workspace_id      uuid        references workspace(id) on delete cascade,
    deprecated_at     timestamptz,
    constraint webhook_event_type_custom_scope check (
        (is_custom_label) = (workspace_id is not null))
);

create index webhook_event_type_ws_idx on webhook_event_type (workspace_id)
    where workspace_id is not null;


-- ---------------------------------------------------------------------------
-- MERGE FIX (CI check 1). `webhook_event_type` carries a nullable `workspace_id`
-- (NULL = a built-in catalogue row, NOT NULL = a workspace's custom label) and
-- slice 60 listed it under "published catalogues, no RLS". A table with a
-- workspace_id column and no policy is exactly what check (1) exists to catch,
-- and a custom label is tenant data. Built-ins stay readable by everyone.
-- ---------------------------------------------------------------------------
alter table webhook_event_type enable row level security;
alter table webhook_event_type force  row level security;
create policy webhook_event_type_catalog_or_tenant on webhook_event_type for all to public
    using      (workspace_id is null or workspace_id = tp_current_workspace())
    with check  (workspace_id = tp_current_workspace());
