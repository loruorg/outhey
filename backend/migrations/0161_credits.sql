create table credit_balance (
    workspace_id uuid        not null references workspace(id) on delete cascade,
    kind         text        not null
        check (kind in ('verification','enrichment','ai','placement')),
    balance      bigint      not null default 0 check (balance  >= 0),
    reserved     bigint      not null default 0 check (reserved >= 0),
    updated_at   timestamptz not null default now(),
    primary key (workspace_id, kind),
    constraint credit_balance_reserved_le_balance check (reserved <= balance)
);

alter table credit_balance set (fillfactor = 70);

create table credit_ledger (
    id           uuid        primary key,                -- UUIDv7
    workspace_id uuid        not null references workspace(id) on delete cascade,
    kind         text        not null
        check (kind in ('verification','enrichment','ai','placement')),
    delta        bigint      not null check (delta <> 0), -- positive = grant, negative = spend
    balance_after bigint     not null check (balance_after >= 0),
    reason       text        not null,
    -- Idempotency key, e.g. 'verify:<lead-uuid>:<attempt>'. The unique constraint
    -- below is what makes a retried job safe; it is the single most important line
    -- in this section (research-pricing §5.4).
    ref          text        not null check (length(ref) between 1 and 200),
    -- For ai_credits, the conversion inputs so credits<->tokens can be re-derived
    -- when model prices move.
    metadata     jsonb       not null default '{}'::jsonb,
    created_at   timestamptz not null default now(),
    unique (workspace_id, kind, ref)
);

create index credit_ledger_ws_idx on credit_ledger (workspace_id, kind, created_at desc);

create table credit_reservation (
    id           uuid        primary key,
    workspace_id uuid        not null references workspace(id) on delete cascade,
    kind         text        not null
        check (kind in ('verification','enrichment','ai','placement')),
    amount       bigint      not null check (amount > 0),
    ref          text        not null check (length(ref) between 1 and 200),
    state        text        not null default 'held'
        check (state in ('held','committed','released')),
    created_at   timestamptz not null,
    expires_at   timestamptz not null,
    settled_at   timestamptz,
    unique (workspace_id, kind, ref),
    constraint credit_reservation_settled_shape check (
        (state = 'held') = (settled_at is null))
);

create index credit_reservation_sweep_idx on credit_reservation (expires_at) where state = 'held';

alter table credit_balance     enable row level security;
alter table credit_balance     force  row level security;
alter table credit_ledger      enable row level security;
alter table credit_ledger      force  row level security;
alter table credit_reservation enable row level security;
alter table credit_reservation force  row level security;

create policy credit_balance_tenant on credit_balance
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy credit_ledger_tenant on credit_ledger
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy credit_reservation_tenant on credit_reservation
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
