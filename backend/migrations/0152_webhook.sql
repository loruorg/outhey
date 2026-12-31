create table webhook (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    url                 text        not null check (url ~* '^https?://' and length(url) <= 2048),
    description         text        check (description is null or length(description) <= 200),
    -- Scopes the subscription to one campaign. Cross-slice FK.
    campaign_id         uuid        references campaign(id) on delete cascade,
    -- The single wildcard: subscribes to every event INCLUDING custom labels added later.
    subscribe_all       boolean     not null default false,
    enabled             boolean     not null default true,
    max_retries         smallint    not null default 8 check (max_retries between 0 and 10),
    concurrency         smallint    not null default 8 check (concurrency between 1 and 64),
    timeout_ms          int         not null default 10000 check (timeout_ms between 1000 and 30000),
    connect_timeout_ms  int         not null default 5000  check (connect_timeout_ms between 500 and 15000),
    -- Non-secret custom headers only; ≤10 keys, hop-by-hop rejected by the application.
    custom_headers      jsonb       not null default '{}'::jsonb,
    -- An `authorization` header is permitted but stored encrypted, never in custom_headers.
    auth_header_ciphertext bytea,
    auth_header_nonce      bytea,
    auth_header_key_id     text,
    consecutive_failures int        not null default 0 check (consecutive_failures >= 0),
    disabled_at         timestamptz,
    disabled_reason     text,
    last_success_at     timestamptz,
    last_failure_at     timestamptz,
    created_by          uuid        references app_user(id) on delete set null,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    constraint webhook_auth_header_shape check (
        (auth_header_ciphertext is null) = (auth_header_nonce is null)
        and (auth_header_ciphertext is null) = (auth_header_key_id is null)),
    constraint webhook_disabled_shape check (
        (disabled_at is null) = (disabled_reason is null))
);

create index webhook_ws_idx on webhook (workspace_id, created_at desc);
create index webhook_enabled_idx on webhook (workspace_id) where enabled;

create table webhook_subscription (
    webhook_id uuid not null references webhook(id) on delete cascade,
    event_type text not null references webhook_event_type(name) on delete cascade,
    primary key (webhook_id, event_type)
);

create index webhook_subscription_type_idx on webhook_subscription (event_type);

create table webhook_secret (
    id           uuid        primary key,
    webhook_id   uuid        not null references webhook(id) on delete cascade,
    ciphertext   bytea       not null,
    nonce        bytea       not null,
    key_id       text        not null,
    -- Last 4 hex chars of the plaintext, for "which secret is this?" in the UI.
    hint         text        not null check (length(hint) = 4),
    created_at   timestamptz not null default now(),
    -- NULL = the current secret. On rotation the old row gets a grace expiry and
    -- both secrets sign, comma-separated, until it passes (design-api §5.4).
    valid_until  timestamptz,
    revoked_at   timestamptz
);

create unique index webhook_secret_current_idx on webhook_secret (webhook_id)
    where valid_until is null and revoked_at is null;
create index webhook_secret_grace_idx on webhook_secret (valid_until)
    where valid_until is not null and revoked_at is null;

alter table webhook              enable row level security;
alter table webhook              force  row level security;
alter table webhook_subscription enable row level security;
alter table webhook_subscription force  row level security;
alter table webhook_secret       enable row level security;
alter table webhook_secret       force  row level security;

create policy webhook_tenant on webhook
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
-- The child tables carry no workspace_id by design (the parent is the boundary and a
-- duplicated tenant column is a second thing to get wrong). Their policy reaches
-- through the parent, which is itself RLS-protected.
create policy webhook_subscription_tenant on webhook_subscription
    using (exists (select 1 from webhook w where w.id = webhook_subscription.webhook_id))
    with check (exists (select 1 from webhook w where w.id = webhook_subscription.webhook_id));
create policy webhook_secret_tenant on webhook_secret
    using (exists (select 1 from webhook w where w.id = webhook_secret.webhook_id))
    with check (exists (select 1 from webhook w where w.id = webhook_secret.webhook_id));

create table webhook_delivery (
    id                 uuid        not null,
    created_at         timestamptz not null,
    workspace_id       uuid        not null,
    webhook_id         uuid        not null,
    event_id           uuid        not null,
    event_occurred_at  timestamptz not null,
    event_type         text        not null,
    attempt            smallint    not null check (attempt between 1 and 32),
    status             text        not null
        check (status in ('succeeded','failed_status','timeout','connect_error',
                          'blocked_ssrf','skipped_disabled')),
    request_headers    jsonb       not null default '{}'::jsonb,
    request_body_bytes int         not null check (request_body_bytes >= 0),
    -- Truncated to 8 KiB by the application, which is also what the UI shows.
    request_body       text,
    response_status    int         check (response_status between 100 and 599),
    response_headers   jsonb,
    response_body      text,
    latency_ms         int         check (latency_ms >= 0),
    error              jsonb,
    signed_with_hints  text[]      not null default '{}'::text[],
    primary key (id, created_at)
) partition by range (created_at);

create table webhook_delivery_default partition of webhook_delivery default;

create unique index webhook_delivery_attempt_uk
    on webhook_delivery (webhook_id, event_id, attempt, created_at);
create index webhook_delivery_list_idx
    on webhook_delivery (workspace_id, webhook_id, created_at desc, id desc);
create index webhook_delivery_failed_idx
    on webhook_delivery (workspace_id, webhook_id, created_at desc)
    where status <> 'succeeded';
create index webhook_delivery_event_idx on webhook_delivery (event_id);

alter table webhook_delivery enable row level security;
alter table webhook_delivery force  row level security;
create policy webhook_delivery_tenant_or_system on webhook_delivery
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('webhook_delivery', 'created_at', 'timestamptz', 'day', 7, 30,
     'autovacuum_vacuum_insert_scale_factor = 0.05, fillfactor = 100',
     '30 days per design-api §5.5, disposed by partition drop. Daily partitions because '
     'the retention window is measured in days and a monthly grain would keep 60.');

create table webhook_dead_letter (
    id                uuid        primary key,
    workspace_id      uuid        not null references workspace(id) on delete cascade,
    webhook_id        uuid        not null references webhook(id) on delete cascade,
    event_id          uuid        not null,
    event_occurred_at timestamptz not null,
    event_type        text        not null,
    attempts          smallint    not null check (attempts >= 1),
    first_failed_at   timestamptz not null,
    last_failed_at    timestamptz not null,
    last_error        jsonb       not null,
    -- The exact bytes that would be re-delivered, so a replay months later is
    -- byte-identical and its signature verifies the same way.
    payload           jsonb       not null,
    replayed_at       timestamptz,
    replayed_by       uuid        references app_user(id) on delete set null,
    created_at        timestamptz not null default now(),
    unique (webhook_id, event_id)
);

create index webhook_dead_letter_list_idx
    on webhook_dead_letter (workspace_id, webhook_id, created_at desc);
create index webhook_dead_letter_open_idx
    on webhook_dead_letter (webhook_id, created_at) where replayed_at is null;

alter table webhook_dead_letter enable row level security;
alter table webhook_dead_letter force  row level security;
create policy webhook_dead_letter_tenant on webhook_dead_letter
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('webhook_subscription',
     'Child of webhook with no workspace_id of its own; its policy is an EXISTS over webhook, so webhooks own policy applies inside the sub-query. Registered because the coverage check keys on the column, not the policy.'),
    ('webhook_secret',
     'Child of webhook holding the encrypted signing secret; same EXISTS-over-webhook policy, plus REVOKE from the analytics role.');

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
