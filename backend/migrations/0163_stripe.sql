create table stripe_event (
    id                 text        primary key,        -- Stripe's evt_... id. THE replay guard.
    type               text        not null,
    api_version        text,
    livemode           boolean     not null,
    signature_verified boolean     not null,
    workspace_id       uuid        references workspace(id) on delete set null,
    received_at        timestamptz not null default now(),
    processed_at       timestamptz,
    status             text        not null default 'received'
        check (status in ('received','processing','processed','ignored','failed')),
    attempts           smallint    not null default 0 check (attempts >= 0),
    payload            jsonb       not null,
    error              jsonb,
    constraint stripe_event_processed_shape check (
        (status in ('processed','ignored')) = (processed_at is not null))
);

create index stripe_event_status_idx on stripe_event (status, received_at)
    where status in ('received','processing','failed');
create index stripe_event_type_idx   on stripe_event (type, received_at desc);


-- ---------------------------------------------------------------------------
-- MERGE FIX (CI check 1). Same shape: `stripe_event.workspace_id` is nullable
-- because the webhook arrives before the workspace is resolved, so the row is
-- written under the system context — but once resolved it is tenant data.
-- ---------------------------------------------------------------------------
alter table stripe_event enable row level security;
alter table stripe_event force  row level security;
create policy stripe_event_tenant_or_system on stripe_event for all to public
    using      (tp_is_system() or workspace_id = tp_current_workspace())
    with check  (tp_is_system() or workspace_id = tp_current_workspace());

create table invoice_snapshot (
    stripe_invoice_id  text        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    number             text,
    status             text        not null,
    currency           text        not null check (currency ~ '^[a-z]{3}$'),
    subtotal_cents     bigint      not null,
    tax_cents          bigint      not null default 0,
    total_cents        bigint      not null,
    amount_paid_cents  bigint      not null default 0,
    period_start       timestamptz,
    period_end         timestamptz,
    hosted_invoice_url text,
    invoice_pdf_url    text,
    finalized_at       timestamptz,
    payload            jsonb       not null,
    created_at         timestamptz not null default now()
);

create index invoice_snapshot_ws_idx on invoice_snapshot (workspace_id, finalized_at desc);

alter table invoice_snapshot enable row level security;
alter table invoice_snapshot force  row level security;
create policy invoice_snapshot_tenant on invoice_snapshot
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

create table stripe_meter_outbox (
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    metric             text        not null references usage_metric(key) on delete restrict,
    bucket_hour        timestamptz not null,
    value              bigint      not null check (value >= 0),
    stripe_customer_id text        not null,
    -- Stripe deduplicates on this identifier, so a retried or double-run shipper
    -- cannot double-bill: "{workspace_id}:{metric}:{unix_hour}".
    identifier         text        not null unique,
    shipped_at         timestamptz,
    attempts           smallint    not null default 0 check (attempts >= 0),
    last_error         jsonb,
    -- Stripe permits only ONE concurrent call per customer per meter, so the shipper
    -- claims by workspace and holds one worker per workspace.
    claimed_by         uuid,
    claimed_until      timestamptz,
    created_at         timestamptz not null default now(),
    primary key (workspace_id, metric, bucket_hour)
);

create index stripe_meter_outbox_pending_idx
    on stripe_meter_outbox (workspace_id, bucket_hour)
    where shipped_at is null;

alter table stripe_meter_outbox enable row level security;
alter table stripe_meter_outbox force  row level security;
create policy stripe_meter_outbox_system on stripe_meter_outbox
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

create table billing_reconciliation_run (
    id             uuid        primary key,
    workspace_id   uuid        references workspace(id) on delete cascade,
    ran_at         timestamptz not null,
    period_start   timestamptz not null,
    status         text        not null check (status in ('clean','drift','failed')),
    -- Recomputed-vs-stored differences, per metric. Logged, never silently fixed.
    drift          jsonb       not null default '{}'::jsonb,
    actions        jsonb       not null default '{}'::jsonb,
    error          jsonb
);

create index billing_reconciliation_run_idx
    on billing_reconciliation_run (workspace_id, ran_at desc);

alter table billing_reconciliation_run enable row level security;
alter table billing_reconciliation_run force  row level security;
create policy billing_reconciliation_run_system on billing_reconciliation_run
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
