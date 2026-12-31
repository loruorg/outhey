create table fact_daily (
    workspace_id        uuid     not null,
    day                 date     not null,
    campaign_id         uuid     not null default '00000000-0000-0000-0000-000000000000'::uuid,
    step_index             smallint not null default -1 check (step_index between -1 and 200),
    variant_id          uuid     not null default '00000000-0000-0000-0000-000000000000'::uuid,
    provider_bucket     smallint not null default 0 check (provider_bucket between 0 and 4),

    -- Transmission
    attempted           int      not null default 0 check (attempted   >= 0),
    accepted            int      not null default 0 check (accepted    >= 0),
    deferred            int      not null default 0 check (deferred    >= 0),
    warmup_attempted    int      not null default 0 check (warmup_attempted >= 0),
    warmup_accepted     int      not null default 0 check (warmup_accepted  >= 0),
    -- Failure taxonomy (research-deliverability §6)
    hard_bounce         int      not null default 0 check (hard_bounce >= 0),
    soft_bounce         int      not null default 0 check (soft_bounce >= 0),
    block               int      not null default 0 check (block       >= 0),
    throttle            int      not null default 0 check (throttle    >= 0),
    tls_fail            int      not null default 0 check (tls_fail    >= 0),
    complaint           int      not null default 0 check (complaint   >= 0),
    unsub               int      not null default 0 check (unsub       >= 0),
    -- Engagement, split by classification because an unclassified open is not a read
    opens_proxy         int      not null default 0 check (opens_proxy        >= 0),
    opens_unclassified  int      not null default 0 check (opens_unclassified >= 0),
    opens_human         int      not null default 0 check (opens_human        >= 0),
    clicks              int      not null default 0 check (clicks         >= 0),
    clicks_scanner      int      not null default 0 check (clicks_scanner >= 0),
    -- Per-lead first-event counts. Additive because each is written exactly once
    -- per lead by campaign_lead's UPDATE ... WHERE field IS NULL.
    leads_contacted     int      not null default 0 check (leads_contacted    >= 0),
    leads_replied       int      not null default 0 check (leads_replied      >= 0),
    leads_auto_replied  int      not null default 0 check (leads_auto_replied >= 0),
    leads_positive      int      not null default 0 check (leads_positive     >= 0),
    opportunities       int      not null default 0 check (opportunities      >= 0),
    opportunity_value_cents bigint not null default 0,

    updated_at          timestamptz not null,
    primary key (workspace_id, day, campaign_id, step_index, variant_id, provider_bucket)
) partition by range (day);

create table fact_daily_default partition of fact_daily default;

create index fact_daily_campaign_idx on fact_daily (workspace_id, campaign_id, day);

alter table fact_daily enable row level security;
alter table fact_daily force  row level security;
create policy fact_daily_tenant on fact_daily
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('fact_daily', 'day', 'date', 'year', 1, null,
     'fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02, '
     'autovacuum_analyze_scale_factor = 0.02, autovacuum_vacuum_cost_delay = 0',
     'Update-heavy: fillfactor 70 keeps the additive upserts HOT. Yearly partitions so a '
     '12-month dashboard query touches one or two. retain_intervals is NULL because '
     'aggregate counters are cheap and deleting a customer''s history by default is a '
     'product decision, not a maintenance one; retention_policy class analytics_fine '
     'drives any dropping.');

create table fact_daily_campaign (
    workspace_id uuid not null,
    day          date not null,
    campaign_id  uuid not null,
    attempted int not null default 0 check (attempted >= 0),
    accepted  int not null default 0 check (accepted  >= 0),
    deferred  int not null default 0 check (deferred  >= 0),
    warmup_attempted int not null default 0 check (warmup_attempted >= 0),
    warmup_accepted  int not null default 0 check (warmup_accepted  >= 0),
    hard_bounce int not null default 0 check (hard_bounce >= 0),
    soft_bounce int not null default 0 check (soft_bounce >= 0),
    block       int not null default 0 check (block       >= 0),
    throttle    int not null default 0 check (throttle    >= 0),
    tls_fail    int not null default 0 check (tls_fail    >= 0),
    complaint   int not null default 0 check (complaint   >= 0),
    unsub       int not null default 0 check (unsub       >= 0),
    opens_proxy        int not null default 0 check (opens_proxy        >= 0),
    opens_unclassified int not null default 0 check (opens_unclassified >= 0),
    opens_human        int not null default 0 check (opens_human        >= 0),
    clicks         int not null default 0 check (clicks         >= 0),
    clicks_scanner int not null default 0 check (clicks_scanner >= 0),
    leads_contacted    int not null default 0 check (leads_contacted    >= 0),
    leads_replied      int not null default 0 check (leads_replied      >= 0),
    leads_auto_replied int not null default 0 check (leads_auto_replied >= 0),
    leads_positive     int not null default 0 check (leads_positive     >= 0),
    opportunities      int not null default 0 check (opportunities      >= 0),
    opportunity_value_cents bigint not null default 0,
    updated_at timestamptz not null,
    primary key (workspace_id, day, campaign_id)
) with (fillfactor = 70);

create index fact_daily_campaign_day_idx on fact_daily_campaign (workspace_id, day);

create table fact_daily_mailbox (
    workspace_id uuid not null,
    day          date not null,
    mailbox_id   uuid not null,
    attempted int not null default 0 check (attempted >= 0),
    accepted  int not null default 0 check (accepted  >= 0),
    deferred  int not null default 0 check (deferred  >= 0),
    warmup_attempted int not null default 0 check (warmup_attempted >= 0),
    warmup_accepted  int not null default 0 check (warmup_accepted  >= 0),
    hard_bounce int not null default 0 check (hard_bounce >= 0),
    soft_bounce int not null default 0 check (soft_bounce >= 0),
    block       int not null default 0 check (block       >= 0),
    throttle    int not null default 0 check (throttle    >= 0),
    tls_fail    int not null default 0 check (tls_fail    >= 0),
    complaint   int not null default 0 check (complaint   >= 0),
    unsub       int not null default 0 check (unsub       >= 0),
    opens_proxy        int not null default 0 check (opens_proxy        >= 0),
    opens_unclassified int not null default 0 check (opens_unclassified >= 0),
    opens_human        int not null default 0 check (opens_human        >= 0),
    clicks         int not null default 0 check (clicks         >= 0),
    clicks_scanner int not null default 0 check (clicks_scanner >= 0),
    leads_contacted    int not null default 0 check (leads_contacted    >= 0),
    leads_replied      int not null default 0 check (leads_replied      >= 0),
    leads_auto_replied int not null default 0 check (leads_auto_replied >= 0),
    leads_positive     int not null default 0 check (leads_positive     >= 0),
    opportunities      int not null default 0 check (opportunities      >= 0),
    opportunity_value_cents bigint not null default 0,
    updated_at timestamptz not null,
    primary key (workspace_id, day, mailbox_id)
) with (fillfactor = 70);

create index fact_daily_mailbox_day_idx on fact_daily_mailbox (workspace_id, day);

create table fact_daily_mailbox_campaign (
    workspace_id    uuid     not null,
    day             date     not null,
    mailbox_id      uuid     not null,
    campaign_id     uuid     not null default '00000000-0000-0000-0000-000000000000'::uuid,
    provider_bucket smallint not null default 0 check (provider_bucket between 0 and 4),
    attempted int not null default 0 check (attempted >= 0),
    accepted  int not null default 0 check (accepted  >= 0),
    deferred  int not null default 0 check (deferred  >= 0),
    warmup_attempted int not null default 0 check (warmup_attempted >= 0),
    warmup_accepted  int not null default 0 check (warmup_accepted  >= 0),
    hard_bounce int not null default 0 check (hard_bounce >= 0),
    soft_bounce int not null default 0 check (soft_bounce >= 0),
    block       int not null default 0 check (block       >= 0),
    throttle    int not null default 0 check (throttle    >= 0),
    tls_fail    int not null default 0 check (tls_fail    >= 0),
    complaint   int not null default 0 check (complaint   >= 0),
    unsub       int not null default 0 check (unsub       >= 0),
    opens_proxy        int not null default 0 check (opens_proxy        >= 0),
    opens_unclassified int not null default 0 check (opens_unclassified >= 0),
    opens_human        int not null default 0 check (opens_human        >= 0),
    clicks         int not null default 0 check (clicks         >= 0),
    clicks_scanner int not null default 0 check (clicks_scanner >= 0),
    leads_contacted    int not null default 0 check (leads_contacted    >= 0),
    leads_replied      int not null default 0 check (leads_replied      >= 0),
    leads_auto_replied int not null default 0 check (leads_auto_replied >= 0),
    leads_positive     int not null default 0 check (leads_positive     >= 0),
    opportunities      int not null default 0 check (opportunities      >= 0),
    opportunity_value_cents bigint not null default 0,
    updated_at timestamptz not null,
    primary key (workspace_id, day, mailbox_id, campaign_id, provider_bucket)
) partition by range (day);

create table fact_daily_mailbox_campaign_default
    partition of fact_daily_mailbox_campaign default;

create index fact_daily_mbxcmp_campaign_idx
    on fact_daily_mailbox_campaign (workspace_id, campaign_id, day);

create table fact_daily_workspace (
    workspace_id uuid not null,
    day          date not null,
    attempted int not null default 0 check (attempted >= 0),
    accepted  int not null default 0 check (accepted  >= 0),
    deferred  int not null default 0 check (deferred  >= 0),
    warmup_attempted int not null default 0 check (warmup_attempted >= 0),
    warmup_accepted  int not null default 0 check (warmup_accepted  >= 0),
    hard_bounce int not null default 0 check (hard_bounce >= 0),
    soft_bounce int not null default 0 check (soft_bounce >= 0),
    block       int not null default 0 check (block       >= 0),
    throttle    int not null default 0 check (throttle    >= 0),
    tls_fail    int not null default 0 check (tls_fail    >= 0),
    complaint   int not null default 0 check (complaint   >= 0),
    unsub       int not null default 0 check (unsub       >= 0),
    opens_proxy        int not null default 0 check (opens_proxy        >= 0),
    opens_unclassified int not null default 0 check (opens_unclassified >= 0),
    opens_human        int not null default 0 check (opens_human        >= 0),
    clicks         int not null default 0 check (clicks         >= 0),
    clicks_scanner int not null default 0 check (clicks_scanner >= 0),
    leads_contacted    int not null default 0 check (leads_contacted    >= 0),
    leads_replied      int not null default 0 check (leads_replied      >= 0),
    leads_auto_replied int not null default 0 check (leads_auto_replied >= 0),
    leads_positive     int not null default 0 check (leads_positive     >= 0),
    opportunities      int not null default 0 check (opportunities      >= 0),
    opportunity_value_cents bigint not null default 0,
    updated_at timestamptz not null,
    primary key (workspace_id, day)
) with (fillfactor = 70);

alter table fact_daily_campaign          enable row level security;
alter table fact_daily_campaign          force  row level security;
alter table fact_daily_mailbox           enable row level security;
alter table fact_daily_mailbox           force  row level security;
alter table fact_daily_mailbox_campaign  enable row level security;
alter table fact_daily_mailbox_campaign  force  row level security;
alter table fact_daily_workspace         enable row level security;
alter table fact_daily_workspace         force  row level security;

create policy fact_daily_campaign_tenant on fact_daily_campaign
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy fact_daily_mailbox_tenant on fact_daily_mailbox
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy fact_daily_mailbox_campaign_tenant on fact_daily_mailbox_campaign
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy fact_daily_workspace_tenant on fact_daily_workspace
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('fact_daily_mailbox_campaign', 'day', 'date', 'year', 1, null,
     'fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02, '
     'autovacuum_analyze_scale_factor = 0.02',
     'Fed from the same rollup pass as fact_daily; carries the mailbox dimension that '
     'fact_daily deliberately does not (§5.2).');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
