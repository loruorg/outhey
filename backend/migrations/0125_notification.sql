create table notification_channel (
    id           uuid        primary key,
    workspace_id uuid        references workspace(id) on delete cascade,  -- NULL = instance-level
    kind         text        not null
        check (kind in ('in_app','email','webhook','slack','teams','web_push','prometheus')),
    name         text        not null check (length(name) between 1 and 120),
    enabled      boolean     not null default true,
    min_severity text        not null default 'warning'
        check (min_severity in ('info','warning','critical')),
    -- Non-secret configuration: recipient addresses, channel names, filters.
    config       jsonb       not null default '{}'::jsonb,
    -- Incoming webhook URLs and signing secrets are credentials.
    credential_ciphertext bytea,
    credential_nonce      bytea,
    credential_key_id     text,
    last_success_at timestamptz,
    last_failure_at timestamptz,
    consecutive_failures int not null default 0 check (consecutive_failures >= 0),
    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    constraint notification_channel_credential_shape check (
        (credential_ciphertext is null) = (credential_nonce is null)
        and (credential_ciphertext is null) = (credential_key_id is null))
);

create index notification_channel_ws_idx on notification_channel (workspace_id, kind)
    where enabled;

create table notification_policy (
    user_id           uuid        not null references app_user(id) on delete cascade,
    workspace_id      uuid        not null references workspace(id) on delete cascade,
    min_severity      text        not null default 'warning'
        check (min_severity in ('info','warning','critical')),
    -- `critical` ignores quiet hours by policy; the columns constrain warning/info only.
    quiet_hours_start time,
    quiet_hours_end   time,
    quiet_hours_tz    text        not null default 'UTC',
    digest_cadence    text        not null default 'daily'
        check (digest_cadence in ('off','hourly','daily')),
    digest_send_at    time        not null default '08:00',
    channels_enabled  text[]      not null default '{in_app,email}'::text[],
    updated_at        timestamptz not null default now(),
    primary key (user_id, workspace_id),
    constraint notification_policy_quiet_hours_shape check (
        (quiet_hours_start is null) = (quiet_hours_end is null))
);

create table notification_delivery (
    id           uuid        primary key,
    workspace_id uuid        references workspace(id) on delete cascade,
    channel_id   uuid        references notification_channel(id) on delete set null,
    user_id      uuid        references app_user(id) on delete cascade,
    incident_id  uuid        references incident(id) on delete cascade,
    kind         text        not null,
    subject      text        not null,
    severity     text        not null check (severity in ('info','warning','critical')),
    status       text        not null
        check (status in ('queued','sent','failed','suppressed_quiet_hours',
                          'suppressed_digest','suppressed_duplicate')),
    attempted_at timestamptz not null,
    delivered_at timestamptz,
    error        jsonb,
    created_at   timestamptz not null default now()
);

create index notification_delivery_ws_idx on notification_delivery (workspace_id, created_at desc);
create index notification_delivery_incident_idx on notification_delivery (incident_id);
create index notification_delivery_user_unread_idx
    on notification_delivery (user_id, created_at desc) where kind = 'in_app';

alter table notification_channel    enable row level security;
alter table notification_channel    force  row level security;
alter table notification_policy enable row level security;
alter table notification_policy force  row level security;
alter table notification_delivery   enable row level security;
alter table notification_delivery   force  row level security;

create policy notification_channel_tenant on notification_channel
    using      (workspace_id is null or workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
create policy notification_preference_tenant on notification_policy
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
create policy notification_delivery_tenant on notification_delivery
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
