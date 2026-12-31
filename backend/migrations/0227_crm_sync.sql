alter table provider drop constraint provider_kind_chk,
    add constraint provider_kind_chk check (kind in (
        'verification', 'enrichment', 'search', 'llm', 'telephony', 'identity', 'crm'
    ));

-- External IDs are unique within one CRM account and object type.
create table crm_record_link (
    workspace_id uuid not null references workspace(id) on delete cascade,
    provider_id uuid not null references provider(id) on delete cascade,
    instance text not null,
    kind text not null check (kind in ('contact','deal')),
    lead_id uuid references lead(id) on delete cascade,
    deal_id uuid references deal(id) on delete cascade,
    local_id uuid generated always as (coalesce(lead_id,deal_id)) stored,
    external_id text not null check (external_id ~ '^[a-zA-Z0-9]{1,20}$'),
    direction text not null check (direction in ('pull','push')),
    synced_at timestamptz not null,
    check ((kind = 'contact') = (lead_id is not null) and (kind = 'deal') = (deal_id is not null)),
    primary key (workspace_id, provider_id, instance, kind, local_id),
    unique (workspace_id, provider_id, instance, kind, external_id)
);
select tp_apply_tenant_rls('crm_record_link');
grant select, insert, update, delete on crm_record_link to outhey_app;
