-- One plan covers the workspace that pays and the workspaces that its owner adds to it.
-- NULL means that the workspace has a plan of its own, or none.
alter table workspace
    add column plan_workspace_id uuid references workspace (id) on delete set null,
    add constraint workspace_plan_is_another check (plan_workspace_id <> id);
create index workspace_plan_idx on workspace (plan_workspace_id) where plan_workspace_id is not null;

create function tp_plan_workspace() returns uuid
    language sql stable
    as $$ select coalesce(plan_workspace_id, id) from workspace where id = tp_current_workspace() $$;

comment on function tp_plan_workspace() is
    'The workspace whose plan covers the current one.';

create policy entitlement_plan_read on entitlement for select
    using (workspace_id = tp_plan_workspace());
create policy workspace_subscription_plan_read on workspace_subscription for select
    using (workspace_id = tp_plan_workspace());

-- Emails sent under one plan in one billing period, by all the workspaces that it covers. The
-- workspace is the one that pays.
create table plan_usage (
    workspace_id uuid        not null references workspace (id) on delete cascade,
    period_start timestamptz not null,
    emails       bigint      not null default 0 check (emails >= 0),
    primary key (workspace_id, period_start)
);

alter table plan_usage set (fillfactor = 70);
alter table plan_usage enable row level security;
alter table plan_usage force  row level security;
create policy plan_usage_covered on plan_usage
    using      (workspace_id = tp_plan_workspace())
    with check (workspace_id = tp_plan_workspace());
grant select, insert, update, delete on plan_usage to outhey_app;

alter table workspace_subscription
    -- 'prepaid' is time that was bought in advance. Nothing renews it.
    add column provider text not null default 'stripe' check (provider in ('stripe', 'prepaid')),
    add column reminded_at timestamptz,
    -- The plan that a card subscription changes to at the end of its period.
    add column next_plan_key text references plan (key),
    -- A card dispute stops a workspace until it is closed in its favor.
    add column suspended_at timestamptz,
    drop column term,
    drop column trial_end,
    drop column effective_entitlements_until,
    drop column previous_plan_key;

-- Months of a plan that were bought in advance. The paid orders give the plan and its end, so a
-- refund takes back exactly what its order gave.
create table plan_order (
    id           uuid        primary key,
    workspace_id uuid        not null references workspace (id) on delete cascade,
    plan_key     text        not null references plan (key),
    -- An upgrade moves the time that runs to a larger plan and adds none.
    kind         text        not null check (kind in ('time', 'upgrade')),
    months       smallint    not null check (months between 1 and 24),
    amount_cents int         not null check (amount_cents > 0),
    invoice_url  text,
    payment_id   text,
    created_at   timestamptz not null,
    paid_at      timestamptz,
    -- NULL for a paid order that waits for the end of a card subscription.
    starts_at    timestamptz,
    refunded_at  timestamptz,
    constraint plan_order_starts_after_payment check (starts_at is null or paid_at is not null)
);
create index plan_order_workspace_idx on plan_order (workspace_id, created_at desc);

alter table plan_order enable row level security;
alter table plan_order force  row level security;
create policy plan_order_tenant_or_system on plan_order
    using      (tp_is_system() or workspace_id = tp_current_workspace())
    with check (tp_is_system() or workspace_id = tp_current_workspace());
grant select, insert, update, delete on plan_order to outhey_app;

-- No released version could issue an invoice with these.
drop table crypto_webhook_event;
drop table crypto_payment;
drop index invoice_snapshot_open_crypto_idx;
alter table invoice_snapshot
    drop column provider,
    drop column crypto_asset,
    drop column crypto_amount_due,
    drop column crypto_rate,
    drop column crypto_rate_quoted_at,
    drop column crypto_amount_received,
    drop column crypto_confirmations,
    drop column crypto_required_confirmations,
    drop column crypto_settlement,
    drop column crypto_expires_at,
    drop column crypto_underpayment_tolerance_bps;

alter table entitlement drop column hard_stop;
-- A plan paid in advance ends at this moment, and no message from a payment service says so.
alter table entitlement rename column effective_until to ends_at;

-- The amounts and the limits are in the program. Checkout compares them with the price in
-- Stripe before it sells anything.
drop table plan_price;
delete from rls_exempt_table where table_name = 'plan_price';
alter table plan
    drop column visible,
    drop column trial_days,
    drop column emails_included,
    drop column contacts_included,
    drop column workspaces_included,
    drop column mailboxes_included,
    drop column seats_included,
    drop column verification_included,
    drop column enrichment_included,
    drop column ai_included,
    drop column placement_included,
    drop column overage_email_per_k_cents,
    drop column features,
    drop column source,
    drop column stripe_product_id;

insert into plan (key, name, rank) values
    ('starter', 'Starter', 1),
    ('growth', 'Growth', 2),
    ('scale', 'Scale', 3)
on conflict (key) do update set name = excluded.name, rank = excluded.rank;

-- A plan has a fixed price, so no usage goes to a meter.
drop table stripe_meter_outbox;
delete from scheduler_tick where name in ('usage_close_hour', 'stripe_meter_ship');
