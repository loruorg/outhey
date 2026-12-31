create table scheduled_report (
    id             uuid        primary key,
    workspace_id   uuid        not null references workspace(id) on delete cascade,
    saved_view_id  uuid        not null references analytics_view(id) on delete cascade,
    name           text        not null check (length(name) between 1 and 120),
    cadence        text        not null check (cadence in ('daily','weekly','monthly')),
    -- ISO-8601 weekday, 1 = Monday. Required for weekly, forbidden otherwise.
    weekday        smallint    check (weekday between 1 and 7),
    -- Day of month, 1–28 only: 29–31 do not exist in every month and a report that
    -- silently skips February is a support ticket. The UI says so.
    month_day      smallint    check (month_day between 1 and 28),
    send_at_time   time        not null,
    timezone       text        not null default 'UTC',
    formats        text[]      not null default '{html}'::text[]
        check (formats <@ '{html,pdf,csv}'::text[] and cardinality(formats) >= 1),
    recipient_user_ids uuid[]  not null default '{}'::uuid[],
    recipient_emails   text[]  not null default '{}'::text[],
    only_if_changed    boolean not null default false,
    -- The change condition, shown in the UI so "nothing changed" is never mysterious.
    change_condition   jsonb,
    enabled        boolean     not null default true,
    next_run_at    timestamptz not null,
    last_run_at    timestamptz,
    created_by     uuid        references app_user(id) on delete set null,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    constraint scheduled_report_cadence_shape check (
        (cadence = 'weekly')  = (weekday   is not null) and
        (cadence = 'monthly') = (month_day is not null)),
    constraint scheduled_report_has_recipient check (
        cardinality(recipient_user_ids) + cardinality(recipient_emails) >= 1)
);

create index scheduled_report_due_idx on scheduled_report (next_run_at) where enabled;
create index scheduled_report_ws_idx  on scheduled_report (workspace_id, name);

create table scheduled_report_run (
    id                  uuid        primary key,
    scheduled_report_id uuid        not null references scheduled_report(id) on delete cascade,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    scheduled_for       timestamptz not null,
    started_at          timestamptz,
    finished_at         timestamptz,
    status              text        not null default 'pending'
        check (status in ('pending','running','delivered','partial','failed','suppressed_no_change')),
    recipients_total     int        not null default 0 check (recipients_total     >= 0),
    recipients_delivered int        not null default 0 check (recipients_delivered >= 0),
    -- The rendered artefact, so a resend delivers the same numbers rather than
    -- recomputing them against a rollup that has since moved.
    artifact_job_id     uuid        references job(id) on delete set null,
    error               jsonb,
    created_at          timestamptz not null default now(),
    unique (scheduled_report_id, scheduled_for)
);

create index scheduled_report_run_list_idx
    on scheduled_report_run (workspace_id, scheduled_for desc);

create table report_share_link (
    id             uuid        primary key,
    workspace_id   uuid        not null references workspace(id) on delete cascade,
    saved_view_id  uuid        not null references analytics_view(id) on delete cascade,
    -- The token is never stored. sha256 of the URL token; lookup is by hash.
    token_hash     bytea       not null unique check (octet_length(token_hash) = 32),
    token_hint     text        not null check (length(token_hint) = 6),
    label          text        not null check (length(label) between 1 and 120),
    mode           text        not null default 'live' check (mode in ('live','snapshot')),
    snapshot_as_of timestamptz,
    -- Client-report defaults from flow-analytics §10.3, all editable per link.
    branding       jsonb       not null default '{}'::jsonb,
    redaction      jsonb       not null default
        '{"mailbox_addresses":true,"sending_domains":true,"lead_emails":true,
          "infrastructure":true,"message_log":true}'::jsonb,
    expires_at     timestamptz,
    revoked_at     timestamptz,
    revoked_by     uuid        references app_user(id) on delete set null,
    created_by     uuid        references app_user(id) on delete set null,
    created_at     timestamptz not null default now(),
    constraint report_share_link_snapshot_shape check (
        (mode = 'snapshot') = (snapshot_as_of is not null))
);

create index report_share_link_ws_idx on report_share_link (workspace_id, created_at desc);
create index report_share_link_live_idx on report_share_link (workspace_id)
    where revoked_at is null;

-- Per-link access log (flow-analytics §10.3). Rate-limited and `noindex` are
-- application concerns; the log is the audit half.
create table report_share_access (
    id            uuid        primary key,
    share_link_id uuid        not null references report_share_link(id) on delete cascade,
    workspace_id  uuid        not null references workspace(id) on delete cascade,
    accessed_at   timestamptz not null,
    ip_prefix     inet,                       -- truncated to /24 or /48 before storage
    user_agent    text,
    outcome       text        not null
        check (outcome in ('served','expired','revoked','rate_limited','not_found'))
);

create index report_share_access_link_idx
    on report_share_access (share_link_id, accessed_at desc);

alter table scheduled_report      enable row level security;
alter table scheduled_report      force  row level security;
alter table scheduled_report_run  enable row level security;
alter table scheduled_report_run  force  row level security;
alter table report_share_link     enable row level security;
alter table report_share_link     force  row level security;
alter table report_share_access   enable row level security;
alter table report_share_access   force  row level security;

create policy scheduled_report_tenant on scheduled_report
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
create policy scheduled_report_run_tenant on scheduled_report_run
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
create policy report_share_link_tenant on report_share_link
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
create policy report_share_access_tenant on report_share_access
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
