-- 0009_tenancy_invite.sql

create table invite (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    email              text        not null
        check (email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'),
    email_normalized   text        not null generated always as (lower(btrim(email))) stored,
    -- `owner` is never invitable (design-api §4.4.2); ownership transfers explicitly.
    role               workspace_role not null check (role <> 'owner'),
    message            text        check (message is null or length(message) <= 500),
    token_sha256       bytea       not null unique check (octet_length(token_sha256) = 32),
    invited_by_user_id uuid        references app_user(id) on delete set null,
    expires_at         timestamptz not null,
    accepted_at        timestamptz,
    accepted_user_id   uuid        references app_user(id) on delete set null,
    revoked_at         timestamptz,
    revoked_by_user_id uuid        references app_user(id) on delete set null,
    resend_count       int         not null default 0 check (resend_count >= 0),
    last_sent_at       timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    constraint invite_terminal_state check (accepted_at is null or revoked_at is null),
    constraint invite_acceptance_names_a_user check ((accepted_at is null) = (accepted_user_id is null))
);

-- `409 invite_pending`, enforced rather than raced.
create unique index invite_one_pending_per_email
    on invite (workspace_id, email_normalized)
    where accepted_at is null and revoked_at is null;

create index invite_workspace_idx on invite (workspace_id, created_at desc);
create index invite_sweep_idx on invite (expires_at) where accepted_at is null and revoked_at is null;

create trigger invite_touch before update on invite
    for each row execute function tp_touch_updated_at();

alter table member add constraint member_invite_fkey
    foreign key (invite_id) references invite(id) on delete set null;

alter table invite enable row level security;
alter table invite force  row level security;
create policy invite_tenant_or_lookup on invite for all to public
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace());

grant select, insert, update, delete on invite to outhey_app;
grant select on invite to outhey_analytics_ro;

create table ownership_transfer (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    from_user_id       uuid        not null references app_user(id) on delete restrict,
    to_user_id         uuid        not null references app_user(id) on delete restrict,
    requested_by_user_id uuid      not null references app_user(id) on delete restrict,
    completed_at       timestamptz not null default now(),
    created_at         timestamptz not null default now(),
    constraint ownership_transfer_moves_somewhere check (from_user_id <> to_user_id)
);
create index ownership_transfer_workspace_idx on ownership_transfer (workspace_id, completed_at desc);

select tp_apply_tenant_rls('ownership_transfer');
grant select, insert on ownership_transfer to outhey_app;

create table resource_transfer (
    id                    uuid        primary key,
    workspace_id          uuid        not null references workspace(id) on delete cascade,  -- source
    target_workspace_id   uuid        not null references workspace(id) on delete restrict,
    requested_by_user_id  uuid        not null references app_user(id) on delete restrict,
    mailbox_ids           uuid[]      not null default '{}' check (cardinality(mailbox_ids) <= 500),
    campaign_ids          uuid[]      not null default '{}' check (cardinality(campaign_ids) <= 100),
    include_leads         boolean     not null default true,
    include_history       boolean     not null default true,
    job_id                uuid,                                   -- §13 cross-slice
    status                text        not null default 'pending'
        check (status in ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    counts                jsonb       not null default '{}'::jsonb,
    error                 text,
    started_at            timestamptz,
    completed_at          timestamptz,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),
    constraint resource_transfer_moves_somewhere check (workspace_id <> target_workspace_id),
    constraint resource_transfer_moves_something
        check (cardinality(mailbox_ids) + cardinality(campaign_ids) > 0)
);
create index resource_transfer_workspace_idx on resource_transfer (workspace_id, created_at desc);
create index resource_transfer_target_idx on resource_transfer (target_workspace_id, created_at desc);
create index resource_transfer_open_idx on resource_transfer (status) where status in ('pending', 'running');

create trigger resource_transfer_touch before update on resource_transfer
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('resource_transfer');
grant select, insert, update on resource_transfer to outhey_app;
