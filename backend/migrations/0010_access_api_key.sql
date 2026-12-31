-- 0010_access_api_key.sql

create table api_scope (
    name         text        primary key check (name ~ '^[a-z_]+:[a-z_]+$'),
    resource     text        not null,
    action       text        not null,
    description  text        not null,
    -- `campaigns:write` implies `campaigns:read`; `admin:*` scopes imply nothing.
    implies      text[]      not null default '{}',
    is_dangerous boolean     not null default false,
    sort_order   int         not null default 0
);

alter table api_scope enable row level security;
alter table api_scope force row level security;
create policy api_scope_readable on api_scope for all to public using (true) with check (false);

insert into rls_exempt_table (table_name, reason) values
    ('api_scope', 'Instance-wide seeded catalogue read by GET /api_keys/scopes. No tenant data.');

grant select on api_scope to outhey_app, outhey_analytics_ro;

create table api_key (
    id                    uuid        primary key,

    -- Exactly one of these is set (design-api §2.2: "bound at creation to exactly
    -- one of: a workspace, or a workspace group").
    workspace_id          uuid        references workspace(id) on delete cascade,
    workspace_group_id    uuid        references workspace_group(id) on delete cascade,

    -- Crockford base32 of `id`. Indexed and unique: the presented key is split on
    -- '_', this segment is looked up once, then the digest is compared.
    public_id             text        not null unique
        check (public_id ~ '^[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{26}$'),
    environment           text        not null default 'live' check (environment in ('live', 'test')),
    -- Display form: "tp_live_01j9x0h7k3q8…". Never enough to authenticate with.
    secret_prefix         text        not null,

    name                  text        not null check (length(btrim(name)) between 1 and 80),
    description           text        check (description is null or length(description) <= 500),

    secret_sha256         bytea       not null check (octet_length(secret_sha256) = 32),
    -- Rolling: POST /api_keys/{id}/roll mints a new secret and keeps the old one
    -- accepted until previous_secret_expires_at, so a deploy can overlap. Same row,
    -- so the key id embedded in already-deployed credentials keeps resolving.
    previous_secret_sha256 bytea      check (previous_secret_sha256 is null
                                             or octet_length(previous_secret_sha256) = 32),
    previous_secret_expires_at timestamptz,
    rolled_at             timestamptz,
    roll_count            int         not null default 0 check (roll_count >= 0),

    scopes                text[]      not null default '{}' check (cardinality(scopes) <= 60),
    -- Snapshot of the creator's role, per design-api §2.4: a key's effective
    -- permission is scopes ∩ the creator's role at creation, re-evaluated on role
    -- change. Storing the snapshot is what makes the re-evaluation job possible.
    granted_role          workspace_role not null,
    scopes_downgraded_at  timestamptz,

    ip_allowlist          cidr[]      not null default '{}' check (cardinality(ip_allowlist) <= 20),

    created_by_user_id    uuid        references app_user(id) on delete set null,
    expires_at            timestamptz,
    last_used_at          timestamptz,
    last_used_ip          inet,
    request_count         bigint      not null default 0 check (request_count >= 0),

    revoked_at            timestamptz,
    revoked_by_user_id    uuid        references app_user(id) on delete set null,
    revocation_reason     text
        check (revocation_reason is null or revocation_reason in
               ('user_revoked', 'rolled', 'creator_removed', 'workspace_deleted',
                'expired', 'leaked', 'admin_revoked')),
    -- Disabled rather than deleted when its creator is removed from the workspace
    -- (design-api §4.4): restorable, and visible in the audit log.
    disabled_at           timestamptz,
    disabled_reason       text,

    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint api_key_binds_to_exactly_one_scope
        check ((workspace_id is not null)::int + (workspace_group_id is not null)::int = 1),
    constraint api_key_previous_secret_is_paired
        check ((previous_secret_sha256 is null) = (previous_secret_expires_at is null)),
    constraint api_key_revocation_is_reasoned
        check ((revoked_at is null) = (revocation_reason is null))
);

-- Name is unique per workspace (design-api §4.5.1) among live keys.
create unique index api_key_name_per_workspace_key
    on api_key (workspace_id, lower(name)) where workspace_id is not null and revoked_at is null;
create unique index api_key_name_per_group_key
    on api_key (workspace_group_id, lower(name)) where workspace_group_id is not null and revoked_at is null;

create index api_key_workspace_idx on api_key (workspace_id, created_at desc) where workspace_id is not null;
create index api_key_group_idx on api_key (workspace_group_id, created_at desc) where workspace_group_id is not null;
-- The expiry sweeper and the "keys expiring soon" nudge.
create index api_key_expiry_idx on api_key (expires_at) where expires_at is not null and revoked_at is null;
-- Grace windows close on a schedule.
create index api_key_roll_grace_idx on api_key (previous_secret_expires_at)
    where previous_secret_expires_at is not null;
-- The nightly re-evaluation job after a role change.
create index api_key_creator_idx on api_key (created_by_user_id) where revoked_at is null;

create trigger api_key_touch before update on api_key
    for each row execute function tp_touch_updated_at();

create or replace function tp_api_key_scopes_are_known() returns trigger
    language plpgsql
as $$
declare
    unknown_scope text;
begin
    select s into unknown_scope
      from unnest(new.scopes) as s
     where not exists (select 1 from api_scope a where a.name = s)
     limit 1;
    if unknown_scope is not null then
        raise exception 'unknown scope %', unknown_scope using errcode = '23514';
    end if;
    return new;
end
$$;

create constraint trigger api_key_scopes_known
    after insert or update of scopes on api_key
    deferrable initially immediate
    for each row execute function tp_api_key_scopes_are_known();

alter table api_key enable row level security;
alter table api_key force  row level security;

create policy api_key_tenant_or_group on api_key for all to public
    using (
            (workspace_id is not null and workspace_id = tp_current_workspace())
         or (workspace_group_id is not null and workspace_group_id = tp_current_workspace_group())
         or tp_is_system()
    )
    with check (
            (workspace_id is not null and workspace_id = tp_current_workspace())
         or (workspace_group_id is not null and workspace_group_id = tp_current_workspace_group())
    );

grant select, insert, update, delete on api_key to outhey_app;
revoke all on api_key from outhey_analytics_ro;
