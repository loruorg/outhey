create table mailbox_daily (
    mailbox_id      uuid        not null,   -- FK added by 0089 (WP-06 owns `mailbox`)
    workspace_id    uuid        not null references workspace(id) on delete cascade,
    local_day       date        not null,
    local_day_tz    text        not null,     -- the IANA zone the day was computed in
    campaign_sent   int         not null default 0 check (campaign_sent   >= 0),
    warmup_sent     int         not null default 0 check (warmup_sent     >= 0),
    replies_received int        not null default 0 check (replies_received>= 0),
    bounces         int         not null default 0 check (bounces         >= 0),
    deferrals       int         not null default 0 check (deferrals       >= 0),
    updated_at      timestamptz not null default now(),
    primary key (mailbox_id, local_day)
);

create index mailbox_daily_ws_idx on mailbox_daily (workspace_id, local_day desc);

alter table mailbox_daily set (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.05);

alter table mailbox_daily enable row level security;
alter table mailbox_daily force  row level security;
create policy mailbox_daily_tenant on mailbox_daily
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
