-- 0005_identity_session.sql

create table session (
    id                    uuid        primary key,
    user_id               uuid        not null references app_user(id) on delete cascade,
    token_sha256          bytea       not null unique check (octet_length(token_sha256) = 32),

    -- Listing (Settings → Security). location_hint comes from a bundled
    -- IP-to-country table; no third-party lookup is ever made (K5).
    ip                    inet,
    user_agent            text,
    location_hint         text,
    client_kind           text        not null default 'browser'
        check (client_kind in ('browser', 'cli', 'mobile')),

    -- Lifecycle. The API exposes idle_expires_at as `expires_at` (design-api §4.1.3);
    -- both bounds exist because design-ops-security §10.3.3 requires both.
    created_at            timestamptz not null default now(),
    last_seen_at          timestamptz not null default now(),
    idle_expires_at       timestamptz not null,
    absolute_expires_at   timestamptz not null,

    -- Step-up. mfa_satisfied_at gates the sensitive operations in design-api §2.6;
    -- elevated_until is the 15-minute re-auth window from design-backend §11.4.
    mfa_satisfied_at      timestamptz,
    elevated_until        timestamptz,

    -- Fixation defence and rotation. A login NEVER reuses a pre-auth row; the new
    -- row records which row it replaced, so "was this session rotated or newly
    -- created" is answerable in an incident.
    rotated_from_session_id uuid      references session(id) on delete set null,
    rotation_reason       text
        check (rotation_reason is null or rotation_reason in
               ('login', 'password_change', 'mfa_change', 'email_change', 'reauth', 'privilege_change')),

    -- The workspace this browser tab last selected. Advisory only: authorisation
    -- is re-read per request and is never trusted from the session (design-ops-security §10.3.3).
    active_workspace_id   uuid,       -- FK added in 0005 tail, after workspace exists

    -- OIDC back-channel logout: the IdP's `sid` claim, when present.
    oidc_identity_id      uuid,       -- FK added in 0006
    oidc_sid              text,

    revoked_at            timestamptz,
    revoked_by_user_id    uuid        references app_user(id) on delete set null,
    revocation_reason     text
        check (revocation_reason is null or revocation_reason in
               ('logout', 'logout_all', 'password_change', 'mfa_change', 'email_change',
                'admin_revoked', 'member_removed', 'user_suspended', 'max_sessions_exceeded',
                'idle_expired', 'absolute_expired', 'oidc_backchannel_logout', 'key_rotation')),

    constraint session_absolute_after_idle check (absolute_expires_at >= idle_expires_at),
    constraint session_revocation_is_reasoned
        check ((revoked_at is null) = (revocation_reason is null))
);

-- The authentication hot path: one unique-index probe per request.
-- (token_sha256 is already unique; named here because it is the query that matters.)

-- "List my sessions" and "sign out everywhere".
create index session_user_active_idx
    on session (user_id, last_seen_at desc) where revoked_at is null;

-- The reaper: expire idle and absolute, oldest first.
create index session_idle_expiry_idx on session (idle_expires_at) where revoked_at is null;
create index session_absolute_expiry_idx on session (absolute_expires_at) where revoked_at is null;

-- TP_SESSION_MAX_PER_USER eviction picks the oldest live session.
create index session_user_created_idx on session (user_id, created_at) where revoked_at is null;

-- Back-channel logout arrives with an sid, not a token.
create index session_oidc_sid_idx on session (oidc_sid) where oidc_sid is not null;

alter table session enable row level security;
alter table session force  row level security;
create policy session_self on session for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('session', 'Looked up by token digest before the user is known; a user-keyed policy would make '
                'login impossible. Restricted to self once app.user_id is set.');

grant select, insert, update, delete on session to outhey_app;
revoke all on session from outhey_analytics_ro;

alter table session add constraint session_active_workspace_fkey
    foreign key (active_workspace_id) references workspace(id) on delete set null;

create table mfa_challenge (
    id             uuid        primary key,
    user_id        uuid        not null references app_user(id) on delete cascade,
    token_sha256   bytea       not null unique check (octet_length(token_sha256) = 32),
    expires_at     timestamptz not null,
    consumed_at    timestamptz,
    attempt_count  int         not null default 0 check (attempt_count >= 0),
    remember       boolean     not null default true,
    next_path      text,       -- validated same-origin path only (design-ops-security §10.11)
    ip             inet,
    user_agent     text,
    created_at     timestamptz not null default now()
);
create index mfa_challenge_sweep_idx on mfa_challenge (expires_at) where consumed_at is null;
create index mfa_challenge_user_idx  on mfa_challenge (user_id, created_at desc);

alter table mfa_challenge enable row level security;
alter table mfa_challenge force  row level security;
create policy mfa_challenge_authn on mfa_challenge for all to public
    using      (tp_is_system() or user_id = tp_current_user())
    with check (tp_is_system() or user_id = tp_current_user());

insert into rls_exempt_table (table_name, reason) values
    ('mfa_challenge', 'Exists only between password verification and factor verification, when no '
                      'authenticated user context has been established.');

grant select, insert, update, delete on mfa_challenge to outhey_app;
revoke all on mfa_challenge from outhey_analytics_ro;
