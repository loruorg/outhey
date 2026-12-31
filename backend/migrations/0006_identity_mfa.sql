-- 0006_identity_mfa.sql

create table user_mfa_factor (
    id                  uuid        primary key,
    user_id             uuid        not null references app_user(id) on delete cascade,
    kind                text        not null check (kind in ('totp')),
    name                text        not null default 'Authenticator app'
        check (length(btrim(name)) between 1 and 60),

    -- Encrypted TOTP seed. AAD = user_id || 'user_mfa_factor' || 'secret' || id
    -- (§0: user-scoped rows bind to user_id where a workspace-scoped row would bind
    -- to workspace_id), so a seed copied onto another user's row fails to open.
    secret_ciphertext   bytea,
    secret_nonce        bytea       check (secret_nonce is null or octet_length(secret_nonce) = 24),
    secret_key_id       text,

    algorithm           text        not null default 'SHA1'
        check (algorithm in ('SHA1', 'SHA256', 'SHA512')),
    digits              smallint    not null default 6 check (digits in (6, 8)),
    step_seconds        smallint    not null default 30 check (step_seconds between 15 and 120),

    -- Replay defence: the last accepted RFC 6238 counter. A code observed over the
    -- shoulder is not valid for the rest of its window (design-ops-security §10.5.3).
    last_accepted_step  bigint,
    last_used_at        timestamptz,
    failure_count       int         not null default 0 check (failure_count >= 0),

    -- Enrolment requires proving one code before the factor becomes active, so a
    -- mis-scanned QR cannot lock anyone out.
    confirmed_at        timestamptz,
    disabled_at         timestamptz,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),

    constraint user_mfa_factor_secret_all_or_none
        check ( (secret_ciphertext is null and secret_nonce is null and secret_key_id is null)
             or (secret_ciphertext is not null and secret_nonce is not null and secret_key_id is not null) ),
    constraint user_mfa_factor_totp_needs_secret
        check (kind <> 'totp' or secret_ciphertext is not null)
);

-- At most one confirmed, enabled TOTP factor per user. Enrolling a replacement
-- means disabling the old row, which is an audited event rather than a silent overwrite.
create unique index user_mfa_factor_one_active_totp
    on user_mfa_factor (user_id)
    where kind = 'totp' and confirmed_at is not null and disabled_at is null;

create index user_mfa_factor_user_idx on user_mfa_factor (user_id, created_at desc);

create trigger user_mfa_factor_touch before update on user_mfa_factor
    for each row execute function tp_touch_updated_at();

alter table user_mfa_factor enable row level security;
alter table user_mfa_factor force  row level security;
create policy user_mfa_factor_self on user_mfa_factor for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('user_mfa_factor', 'Verified during login, before a workspace exists in context.');

grant select, insert, update, delete on user_mfa_factor to outhey_app;
revoke all on user_mfa_factor from outhey_analytics_ro;

create table user_recovery_code (
    id           uuid        primary key,
    user_id      uuid        not null references app_user(id) on delete cascade,
    -- Regenerating replaces the whole set atomically; batch_id makes "which set
    -- is current" a single equality rather than a timestamp comparison.
    batch_id     uuid        not null,
    ordinal      smallint    not null check (ordinal between 1 and 20),
    code_hash    text        not null check (code_hash like '$argon2id$%'),
    used_at      timestamptz,
    used_ip      inet,
    superseded_at timestamptz,
    created_at   timestamptz not null default now(),
    unique (batch_id, ordinal)
);

-- Verification loads the live set for one user: ten rows, one index hit.
create index user_recovery_code_live_idx
    on user_recovery_code (user_id) where used_at is null and superseded_at is null;

alter table user_recovery_code enable row level security;
alter table user_recovery_code force  row level security;
create policy user_recovery_code_self on user_recovery_code for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('user_recovery_code', 'Verified during login, before a workspace exists in context.');

grant select, insert, update, delete on user_recovery_code to outhey_app;
revoke all on user_recovery_code from outhey_analytics_ro;
