-- 0007_identity_oidc.sql

create table oidc_identity (
    id                 uuid        primary key,
    user_id            uuid        not null references app_user(id) on delete cascade,
    issuer             text        not null check (length(issuer) between 1 and 512),
    subject            text        not null check (length(subject) between 1 and 255),
    -- The address the IdP asserted at link time. Kept separately from app_user.email
    -- because an IdP may change it and we must not silently retarget a local account.
    email_at_link      text,
    preferred_username text,
    -- Group claim values from the last login, used for OIDC_ADMIN_GROUPS mapping.
    groups             text[]      not null default '{}',
    claims             jsonb       not null default '{}'::jsonb,
    auto_provisioned   boolean     not null default false,
    last_login_at      timestamptz,
    disabled_at        timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    -- One local user per (issuer, subject). The pair is the IdP's stable identifier;
    -- email is explicitly NOT the join key, because email is mutable at the IdP.
    unique (issuer, subject)
);
create index oidc_identity_user_idx on oidc_identity (user_id);

create trigger oidc_identity_touch before update on oidc_identity
    for each row execute function tp_touch_updated_at();

create table oidc_login_flow (
    id                uuid        primary key,
    state_sha256      bytea       not null unique check (octet_length(state_sha256) = 32),
    nonce             text        not null,          -- compared against the id_token nonce claim
    code_verifier     text        not null,          -- PKCE S256; lives ≤ 10 minutes
    redirect_path     text,                          -- same-origin path only
    link_user_id      uuid        references app_user(id) on delete cascade,  -- set when linking, not logging in
    ip                inet,
    user_agent        text,
    expires_at        timestamptz not null,
    consumed_at       timestamptz,
    created_at        timestamptz not null default now(),
    constraint oidc_login_flow_expiry_after_creation check (expires_at > created_at)
);
create index oidc_login_flow_sweep_idx on oidc_login_flow (expires_at) where consumed_at is null;

alter table oidc_identity enable row level security;
alter table oidc_identity force  row level security;
create policy oidc_identity_self on oidc_identity for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

alter table oidc_login_flow enable row level security;
alter table oidc_login_flow force  row level security;
create policy oidc_login_flow_authn on oidc_login_flow for all to public
    using (true) with check (true);

insert into rls_exempt_table (table_name, reason) values
    ('oidc_identity',   'Resolved during the SSO callback, before any local session exists.'),
    ('oidc_login_flow', 'Pre-authentication flow state keyed by a 256-bit state digest.');

grant select, insert, update, delete on oidc_identity, oidc_login_flow to outhey_app;
revoke all on oidc_identity, oidc_login_flow from outhey_analytics_ro;

-- Deferred FK from §3: a session may have been minted by an SSO login.
alter table session add constraint session_oidc_identity_fkey
    foreign key (oidc_identity_id) references oidc_identity(id) on delete set null;
