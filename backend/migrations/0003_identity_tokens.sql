-- 0003_identity_tokens.sql

create table email_verification_token (
    id            uuid        primary key,
    user_id       uuid        not null references app_user(id) on delete cascade,
    email         text        not null,          -- the address being proven, snapshotted
    token_sha256  bytea       not null unique check (octet_length(token_sha256) = 32),
    expires_at    timestamptz not null,
    consumed_at   timestamptz,
    created_ip    inet,
    created_at    timestamptz not null default now(),
    constraint email_verification_token_expiry_after_creation check (expires_at > created_at)
);
create index email_verification_token_user_idx
    on email_verification_token (user_id, created_at desc);
create index email_verification_token_sweep_idx
    on email_verification_token (expires_at) where consumed_at is null;

create table password_reset_token (
    id             uuid        primary key,
    user_id        uuid        not null references app_user(id) on delete cascade,
    token_sha256   bytea       not null unique check (octet_length(token_sha256) = 32),
    expires_at     timestamptz not null,
    consumed_at    timestamptz,
    -- Set when a newer reset request supersedes this one, so "why did my link
    -- stop working" is answerable from the row rather than inferred.
    invalidated_at timestamptz,
    invalidated_reason text
        check (invalidated_reason is null or invalidated_reason in
               ('superseded', 'password_changed', 'user_suspended', 'admin_revoked')),
    created_ip     inet,
    created_user_agent text,
    created_at     timestamptz not null default now(),
    constraint password_reset_token_expiry_after_creation check (expires_at > created_at)
);
-- At most one live reset per user: the enforcement behind "issuing a new link
-- kills the old one", rather than a convention the handler is trusted to follow.
create unique index password_reset_token_one_live_per_user
    on password_reset_token (user_id)
    where consumed_at is null and invalidated_at is null;
create index password_reset_token_sweep_idx
    on password_reset_token (expires_at) where consumed_at is null;

create table user_email_change (
    id            uuid        primary key,
    user_id       uuid        not null references app_user(id) on delete cascade,
    new_email     text        not null
        check (new_email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'),
    new_email_normalized text not null
        generated always as (lower(btrim(new_email))) stored,
    token_sha256  bytea       not null unique check (octet_length(token_sha256) = 32),
    expires_at    timestamptz not null,
    confirmed_at  timestamptz,
    cancelled_at  timestamptz,
    -- design-ops-security §10.3.3: the OLD address is notified. Recorded so the
    -- notification is provably sent to the address that is losing control.
    old_email     text        not null,
    old_email_notified_at timestamptz,
    created_ip    inet,
    created_at    timestamptz not null default now(),
    constraint user_email_change_terminal_state
        check (confirmed_at is null or cancelled_at is null)
);
create unique index user_email_change_one_live_per_user
    on user_email_change (user_id) where confirmed_at is null and cancelled_at is null;

alter table email_verification_token enable row level security;
alter table email_verification_token force  row level security;
create policy email_verification_token_self on email_verification_token for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

alter table password_reset_token enable row level security;
alter table password_reset_token force  row level security;
create policy password_reset_token_self on password_reset_token for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

alter table user_email_change enable row level security;
alter table user_email_change force  row level security;
create policy user_email_change_self on user_email_change for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('email_verification_token', 'Pre-authentication credential table, keyed by 256-bit token digest.'),
    ('password_reset_token',     'Pre-authentication credential table, keyed by 256-bit token digest.'),
    ('user_email_change',        'Per-user credential table, keyed by 256-bit token digest.');

grant select, insert, update, delete on
    email_verification_token, password_reset_token, user_email_change to outhey_app;
revoke all on email_verification_token, password_reset_token, user_email_change
    from outhey_analytics_ro;

-- 0003_identity_tokens.sql (continued)

create table login_attempt (
    id               uuid        primary key,
    occurred_at      timestamptz not null default now(),
    -- Normalised address as submitted. Present even when no user matched, which
    -- is the whole point: an attack on a non-existent account is still an attack.
    email_normalized text        not null,
    user_id          uuid        references app_user(id) on delete set null,
    ip               inet,
    user_agent       text,
    outcome          text        not null
        check (outcome in ('success', 'invalid_password', 'unknown_user', 'locked',
                           'suspended', 'sso_required', 'mfa_required', 'mfa_success',
                           'mfa_invalid', 'recovery_code_used', 'recovery_code_invalid')),
    mfa_method       text
        check (mfa_method is null or mfa_method in ('totp', 'recovery_code')),
    session_id       uuid,               -- set on success; FK added in 0005 after session exists
    request_id       text,
    created_at       timestamptz not null default now()
);

-- The account limiter: "N failures in the last window".
create index login_attempt_account_idx on login_attempt (email_normalized, occurred_at desc);
-- The IP limiter, and the "spraying from one host" query.
create index login_attempt_ip_idx on login_attempt (ip, occurred_at desc) where ip is not null;
-- Retention pruning and the security screen's per-user history.
create index login_attempt_user_idx on login_attempt (user_id, occurred_at desc) where user_id is not null;

create table login_lockout (
    subject_kind        text        not null check (subject_kind in ('account', 'ip')),
    subject             text        not null,   -- email_normalized, or the client address as text
    failure_count       int         not null default 0 check (failure_count >= 0),
    first_failure_at    timestamptz,
    last_failure_at     timestamptz,
    locked_until        timestamptz,
    -- Doubling per consecutive lockout, 15m → 24h cap (design-ops-security §10.5.3).
    consecutive_lockouts int        not null default 0 check (consecutive_lockouts >= 0),
    updated_at          timestamptz not null default now(),
    primary key (subject_kind, subject)
);
create index login_lockout_expiry_idx on login_lockout (locked_until) where locked_until is not null;

-- Both are pre-authentication tables by definition; the policy is honest about it.
alter table login_attempt enable row level security;
alter table login_attempt force  row level security;
create policy login_attempt_authn on login_attempt for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (true);

alter table login_lockout enable row level security;
alter table login_lockout force  row level security;
create policy login_lockout_authn on login_lockout for all to public
    using (true) with check (true);

insert into rls_exempt_table (table_name, reason) values
    ('login_attempt', 'Written before the identity is known; the submitted address may match no user. '
                      'Isolation here is by grant, not by policy — see §1.6.'),
    ('login_lockout', 'Keyed by submitted address or client IP, both known only pre-authentication.');

grant select, insert, update, delete on login_attempt, login_lockout to outhey_app;
grant select on login_attempt to outhey_analytics_ro;
