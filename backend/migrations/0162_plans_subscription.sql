create table plan (
    key                   text        primary key check (key ~ '^[a-z][a-z0-9_]*$'),
    name                  text        not null,
    rank                  smallint    not null check (rank >= 0),   -- upgrade/downgrade direction
    visible               boolean     not null default true,
    trial_days            int         not null default 0 check (trial_days between 0 and 365),
    -- NULL means UNLIMITED, everywhere, without exception. This is the column-level
    -- expression of "a self-host install is unlimited".
    emails_included       bigint      check (emails_included       is null or emails_included       >= 0),
    contacts_included     bigint      check (contacts_included     is null or contacts_included     >= 0),
    workspaces_included   int         check (workspaces_included   is null or workspaces_included   >= 0),
    mailboxes_included    int         check (mailboxes_included    is null or mailboxes_included    >= 0),
    seats_included        int         check (seats_included        is null or seats_included        >= 0),
    verification_included bigint      check (verification_included is null or verification_included >= 0),
    enrichment_included   bigint      check (enrichment_included   is null or enrichment_included   >= 0),
    ai_included           bigint      check (ai_included           is null or ai_included           >= 0),
    placement_included    int         check (placement_included    is null or placement_included    >= 0),
    overage_email_per_k_cents int     check (overage_email_per_k_cents is null
                                             or overage_email_per_k_cents >= 0),
    -- Service features only. NO software capability is ever gated (SPEC §7.27).
    features              text[]      not null default '{}'::text[],
    source                text        not null default 'file'
        check (source in ('file','stripe','manual')),
    stripe_product_id     text        unique,
    updated_at            timestamptz not null default now()
);

insert into plan (key, name, rank, visible, source) values
    ('self_hosted', 'Self-hosted', 0, false, 'file');
-- Every limit column is NULL: a self-hosted install is unlimited by construction,
-- and this row exists so entitlement resolution has something to name even when
-- billing has never been configured.

create table plan_price (
    plan_key       text    not null references plan(key) on delete cascade,
    term           text    not null check (term in ('monthly','annual')),
    currency       text    not null check (currency ~ '^[a-z]{3}$'),
    unit_amount_cents int  not null check (unit_amount_cents >= 0),
    -- The application never hardcodes a price_... id; it resolves by lookup_key so
    -- a price can be replaced without a deploy (research-pricing §4.1).
    lookup_key     text    not null,
    stripe_price_id text   unique,
    active         boolean not null default true,
    primary key (plan_key, term, currency),
    unique (lookup_key, currency)
);

create table workspace_subscription (
    workspace_id           uuid        primary key references workspace(id) on delete cascade,
    plan_key               text        not null references plan(key) on delete restrict,
    status                 text        not null
        check (status in ('trialing','active','past_due','unpaid','canceled','paused','self_hosted')),
    stripe_customer_id     text        unique,
    stripe_subscription_id text        unique,
    term                   text        check (term in ('monthly','annual')),
    currency               text        check (currency ~ '^[a-z]{3}$'),
    current_period_start   timestamptz,
    current_period_end     timestamptz,
    trial_end              timestamptz,
    cancel_at_period_end   boolean     not null default false,
    -- Dunning: past_due inside grace applies FULL limits and only sets a banner.
    -- A live campaign is never interrupted for an expired card (design-api §4.23.1).
    grace_until            timestamptz,
    -- The mid-cycle portal-downgrade rule (research-pricing §4.6): honour the OLD
    -- capacity until this instant even though plan_key already reads lower.
    effective_entitlements_until timestamptz,
    previous_plan_key      text        references plan(key) on delete set null,
    synced_at              timestamptz,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),
    constraint workspace_subscription_period check (
        current_period_end is null or current_period_start is null
        or current_period_end > current_period_start)
);

create index workspace_subscription_status_idx on workspace_subscription (status)
    where status in ('past_due','unpaid','trialing');
create index workspace_subscription_sync_idx on workspace_subscription (synced_at nulls first);

alter table workspace_subscription enable row level security;
alter table workspace_subscription force  row level security;
create policy workspace_subscription_tenant on workspace_subscription
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- One indexed single-row read on the request path. Never Stripe, never a sum.
create table entitlement (
    workspace_id       uuid        primary key references workspace(id) on delete cascade,
    plan_key           text        not null references plan(key) on delete restrict,
    status             text        not null
        check (status in ('trialing','active','past_due','unpaid','canceled','paused','self_hosted')),
    emails_limit       bigint      check (emails_limit       is null or emails_limit       >= 0),
    contacts_limit     bigint      check (contacts_limit     is null or contacts_limit     >= 0),
    workspaces_limit   int         check (workspaces_limit   is null or workspaces_limit   >= 0),
    mailboxes_limit    int         check (mailboxes_limit    is null or mailboxes_limit    >= 0),
    seats_limit        int         check (seats_limit        is null or seats_limit        >= 0),
    features           text[]      not null default '{}'::text[],
    hard_stop          boolean     not null default false,  -- true only for trialing / free
    read_only          boolean     not null default false,  -- after grace, or unpaid/canceled
    banner             text        check (banner in ('payment_failed','trial_ending','over_limit',
                                                     'read_only','dispute_suspended')),
    effective_until    timestamptz,
    grace_until        timestamptz,
    source             text        not null default 'file'
        check (source in ('file','stripe','override')),
    override_note      text,
    resolved_at        timestamptz not null default now()
);

alter table entitlement set (fillfactor = 70);

alter table entitlement enable row level security;
alter table entitlement force  row level security;
create policy entitlement_tenant on entitlement
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- Generic Stripe object mapping, so no other table has to grow a stripe_* column.
create table stripe_object_map (
    object_type  text        not null
        check (object_type in ('customer','subscription','subscription_item','product','price',
                               'invoice','checkout_session','credit_grant','meter','payment_method')),
    stripe_id    text        not null,
    workspace_id uuid        references workspace(id) on delete cascade,
    local_id     text,                              -- plan.key, credit kind, etc.
    livemode     boolean     not null,
    metadata     jsonb       not null default '{}'::jsonb,
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    primary key (object_type, stripe_id)
);

create index stripe_object_map_ws_idx on stripe_object_map (workspace_id, object_type);

alter table stripe_object_map enable row level security;
alter table stripe_object_map force  row level security;
create policy stripe_object_map_tenant_or_system on stripe_object_map
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('plan',
     'Editable plan catalogue (deploy/plans.toml, SPEC s7.27); instance-wide by definition.'),
    ('plan_price',
     'Child of plan; instance-wide by definition.');
