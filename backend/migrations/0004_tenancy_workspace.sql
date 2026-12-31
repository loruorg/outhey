-- 0004_tenancy_workspace.sql (before `member`)
-- Ascending order is deliberate: greatest(direct_role, group_role) is then the
-- effective role from design-api §4.3.6, computed in one expression.
create type workspace_role as enum ('viewer', 'editor', 'admin', 'owner');

-- 0004_tenancy_workspace.sql

create table workspace (
    id                    uuid        primary key,
    name                  text        not null check (length(btrim(name)) between 1 and 80),
    -- Used in white-label URLs (design-api §4.3.1), so uniqueness is instance-wide.
    slug                  text        not null check (slug ~ '^[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])$'),
    timezone              text        not null default 'UTC' check (length(timezone) between 1 and 64),
    language              text        not null default 'en' check (language ~ '^[a-z]{2}$'),

    group_id              uuid,       -- FK added in 0008, after workspace_group exists
    -- Denormalised from `member` for the API's workspace object. `member` is
    -- authoritative; the trigger below keeps this column honest.
    owner_user_id         uuid        not null references app_user(id) on delete restrict,

    default_opportunity_value_amount bigint not null default 0
        check (default_opportunity_value_amount >= 0),
    default_opportunity_currency     text   not null default 'usd'
        check (default_opportunity_currency ~ '^[a-z]{3}$'),

    -- Billing tier key. Text, not an FK, because `plan` lives in slice 60 and is an
    -- editable catalogue (deploy/plans.toml, SPEC §7.27) that may be absent entirely
    -- on a self-hosted instance. §13 records the soft reference.
    plan_key              text        not null default 'self_hosted',

    -- Scheduled deletion (design-api §4.3.2). The workspace keeps serving reads and
    -- exports until the deadline; a job hard-deletes at scheduled_deletion_at.
    scheduled_deletion_at timestamptz,
    deletion_requested_at  timestamptz,
    deletion_requested_by  uuid references app_user(id) on delete set null,
    deletion_reason        text,
    deleted_at            timestamptz,

    suspended_at          timestamptz,
    suspension_reason     text,

    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint workspace_deletion_is_scheduled_first
        check (deleted_at is null or scheduled_deletion_at is not null),
    constraint workspace_deletion_request_is_paired
        check ((scheduled_deletion_at is null) = (deletion_requested_at is null))
);

create unique index workspace_slug_key on workspace (slug) where deleted_at is null;
create index workspace_group_idx on workspace (group_id) where group_id is not null and deleted_at is null;
create index workspace_owner_idx on workspace (owner_user_id) where deleted_at is null;
-- The hard-delete sweeper.
create index workspace_scheduled_deletion_idx
    on workspace (scheduled_deletion_at) where scheduled_deletion_at is not null and deleted_at is null;

create trigger workspace_touch before update on workspace
    for each row execute function tp_touch_updated_at();


create table member (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    user_id            uuid        not null references app_user(id) on delete cascade,
    role               workspace_role not null,
    status             text        not null default 'active'
        check (status in ('active', 'suspended')),
    invited_by_user_id uuid        references app_user(id) on delete set null,
    invite_id          uuid,                              -- FK added after `invite` exists
    joined_at          timestamptz not null default now(),
    last_active_at     timestamptz,
    -- Soft removal: DELETE /members/{id} sets removed_at so the audit trail keeps a
    -- referent and so "restore, it was a mistake" is possible (design-api §4.4).
    removed_at         timestamptz,
    removed_by_user_id uuid        references app_user(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);

-- One live membership per (workspace, user).
create unique index member_workspace_user_key
    on member (workspace_id, user_id) where removed_at is null;

-- Exactly one owner per workspace, enforced structurally rather than by handler
-- discipline. This is what makes `409 last_owner` unfakeable.
--
-- An EXCLUDE constraint rather than a partial unique index, because only a
-- constraint can be DEFERRABLE and the ownership transfer in §7.2 needs that.
-- `using btree` keeps it a plain btree index — no btree_gist, no extension.
alter table member add constraint member_one_owner_per_workspace
    exclude using btree (workspace_id with =)
    where (role = 'owner' and removed_at is null)
    deferrable initially immediate;

create index member_user_idx on member (user_id) where removed_at is null;
create index member_workspace_role_idx on member (workspace_id, role) where removed_at is null;

create trigger member_touch before update on member
    for each row execute function tp_touch_updated_at();

alter table workspace enable row level security;
alter table workspace force  row level security;

-- The one table scoped by its own primary key. A member may see any workspace they
-- belong to (needed by GET /users/me/workspaces, which runs with no active workspace);
-- inside a workspace context, that workspace. Creation is allowed when the creator
-- is naming themselves owner, which is what POST /workspaces does.
create policy workspace_member_visible on workspace for all to public
    using (
            id = tp_current_workspace()
         or exists (select 1 from member m
                     where m.workspace_id = workspace.id
                       and m.user_id      = tp_current_user()
                       and m.removed_at is null)
         or (group_id is not null and group_id = tp_current_workspace_group())
    )
    with check (
            id = tp_current_workspace()
         or owner_user_id = tp_current_user()
    );

grant select, insert, update, delete on workspace to outhey_app;
grant select on workspace to outhey_analytics_ro;

-- Deferred FKs from §2 and §3, now that workspace exists.
alter table app_user add constraint app_user_last_active_workspace_fkey
    foreign key (last_active_workspace_id) references workspace(id) on delete set null;


-- 0004_tenancy_workspace.sql, after `member` exists
drop policy app_user_self on app_user;
create policy app_user_self_or_comember on app_user for all to public
    using (
            tp_is_system()
         or id = tp_current_user()
         or exists (select 1 from member m
                     where m.user_id      = app_user.id
                       and m.workspace_id = tp_current_workspace()
                       and m.removed_at is null)
    )
    with check (
            tp_is_system()
         or id = tp_current_user()
    );

insert into rls_exempt_table (table_name, reason) values
    ('app_user', 'A user is instance-global and belongs to N workspaces. Policy app_user_self_or_comember '
                 'restricts to self plus co-members of the active workspace.');

create or replace function tp_sync_workspace_owner() returns trigger
    language plpgsql
as $$
begin
    if (tg_op = 'DELETE') then
        return old;
    end if;
    if new.role = 'owner' and new.removed_at is null then
        update workspace set owner_user_id = new.user_id, updated_at = now()
         where id = new.workspace_id and owner_user_id is distinct from new.user_id;
    end if;
    return new;
end
$$;

create trigger member_sync_workspace_owner
    after insert or update of role, removed_at on member
    for each row execute function tp_sync_workspace_owner();

alter table member enable row level security;
alter table member force  row level security;

-- GUC comparisons only. This policy must not reference another table: `workspace`
-- references `member`, and a reference back would be a cycle (§1.5).
create policy member_tenant_or_self on member for all to public
    using      (workspace_id = tp_current_workspace() or user_id = tp_current_user())
    with check (workspace_id = tp_current_workspace() or user_id = tp_current_user());

grant select, insert, update, delete on member to outhey_app;
grant select on member to outhey_analytics_ro;

create table workspace_preference (
    workspace_id                        uuid        primary key
        references workspace(id) on delete cascade,

    auto_tag_lead_status_in_replies     boolean     not null default true,
    auto_tag_out_of_office              boolean     not null default true,
    update_existing_labels_with_ai      boolean     not null default false,
    disable_global_lead_status_sync     boolean     not null default false,
    show_auto_replies_in_inbox          boolean     not null default true,
    save_non_platform_emails            boolean     not null default true,
    save_undelivered_emails             boolean     not null default true,
    only_notify_in_crm                  boolean     not null default false,

    auto_pause_high_bounce              boolean     not null default true,
    auto_pause_bounce_threshold_pct     int         not null default 5
        check (auto_pause_bounce_threshold_pct between 1 and 50),
    auto_pause_min_sends                int         not null default 50
        check (auto_pause_min_sends >= 0),

    single_sending_account_per_time_gap boolean     not null default false,
    send_emails_one_at_a_time           boolean     not null default false,
    sticky_sending_accounts             boolean     not null default true,
    reset_variant_usage_daily           boolean     not null default false,
    campaign_limit_reset_tz             text        not null default 'UTC'
        check (length(campaign_limit_reset_tz) between 1 and 64),
    esp_matching_enabled                boolean     not null default false,
    disable_open_tracking_globally      boolean     not null default true,
    always_send_first_email_text_only   boolean     not null default false,
    suggest_replies_with_ai             boolean     not null default false,

    data_retention_days_messages        int
        check (data_retention_days_messages is null or data_retention_days_messages >= 365),
    data_retention_days_events          int
        check (data_retention_days_events is null or data_retention_days_events >= 30),

    offline_mode                        boolean     not null default false,
    require_mfa                         boolean     not null default false,
    allowed_email_domains               text[]      not null default '{}',
    two_way_inbox_sync                  boolean     not null default false,

    -- Session/API policy the workspace may tighten beyond the instance default.
    admins_can_invite_admins            boolean     not null default true,

    updated_at                          timestamptz not null default now()
);

create trigger workspace_preference_touch before update on workspace_preference
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('workspace_preference');
grant select, insert, update, delete on workspace_preference to outhey_app;
grant select on workspace_preference to outhey_analytics_ro;

create table workspace_branding (
    workspace_id           uuid        primary key references workspace(id) on delete cascade,
    product_name           text        check (product_name is null or length(btrim(product_name)) between 1 and 40),
    logo_file_id           uuid,                        -- §13 cross-slice
    logo_dark_file_id      uuid,                        -- §13 cross-slice
    favicon_file_id        uuid,                        -- §13 cross-slice
    primary_color          text        check (primary_color is null or primary_color ~ '^#[0-9a-fA-F]{6}$'),
    custom_domain          text        check (custom_domain is null or
                                              custom_domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])$'),
    custom_domain_verified_at   timestamptz,
    custom_domain_certificate_at timestamptz,
    support_email          text,
    support_url            text,
    hide_powered_by        boolean     not null default false,
    updated_at             timestamptz not null default now(),
    constraint workspace_branding_domain_serves_only_when_ready
        check (custom_domain_certificate_at is null or custom_domain_verified_at is not null)
);

-- A custom domain routes requests, so it must be unique across the instance.
create unique index workspace_branding_custom_domain_key
    on workspace_branding (lower(custom_domain)) where custom_domain is not null;

create trigger workspace_branding_touch before update on workspace_branding
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('workspace_branding');
grant select, insert, update, delete on workspace_branding to outhey_app;

drop policy workspace_branding_tenant_isolation on workspace_branding;
create policy workspace_branding_tenant_or_host on workspace_branding for all to public
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace());

create table instance_bootstrap (
    id            boolean     primary key default true check (id),
    completed_at  timestamptz not null default now(),
    bootstrap_user_id uuid    references app_user(id) on delete set null,
    bootstrap_workspace_id uuid references workspace(id) on delete set null
);

alter table instance_bootstrap enable row level security;
alter table instance_bootstrap force row level security;
create policy instance_bootstrap_readable on instance_bootstrap for all to public
    using (true) with check (true);

insert into rls_exempt_table (table_name, reason) values
    ('instance_bootstrap', 'Instance-level one-row guard; read before any user or workspace exists.');

grant select, insert on instance_bootstrap to outhey_app;
