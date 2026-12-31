-- ---------------------------------------------------------------------------
-- 0084_credentials_probes.sql
-- Every secret in this slice lives here, in the four-column group of §0.4.
-- ---------------------------------------------------------------------------

create table mailbox_credential (
    id                  uuid        primary key,
    workspace_id        uuid        not null
                            references workspace (id) on delete cascade,
    mailbox_id          uuid        not null
                            references mailbox (id) on delete cascade,
    purpose             text        not null
                            check (purpose in (
                                'imap_password','smtp_password','relay_password','app_password',
                                'oauth_access_token','oauth_refresh_token','graph_delegated_token')),
    -- The four-column encrypted group. Never a bare blob.
    secret_ciphertext   bytea       not null
                            check (octet_length(secret_ciphertext) >= 17
                                   and octet_length(secret_ciphertext) <= 65536),
    secret_nonce        bytea       not null
                            check (octet_length(secret_nonce) = 24),
    secret_key_id       text        not null,
    secret_alg          text        not null default 'xchacha20poly1305'
                            check (secret_alg in ('xchacha20poly1305')),
    -- Rotation and the "keep the previous working credential" rule.
    version             integer     not null default 1 check (version >= 1),
    status              text        not null default 'active'
                            check (status in ('active','superseded','revoked','rejected')),
    supersedes_id       uuid        references mailbox_credential (id) on delete set null,
    expires_at          timestamptz,
    last_verified_at    timestamptz,
    last_rejected_at    timestamptz,
    last_error          jsonb,
    created_by          uuid        references app_user (id) on delete set null,
    created_at          timestamptz not null default now(),
    revoked_at          timestamptz,

    constraint mailbox_credential_key_id_shape
        check (secret_key_id ~ '^v[0-9]{1,4}$'),
    constraint mailbox_credential_revoked_pair check (
        (status = 'revoked') = (revoked_at is not null)
    )
);

-- Exactly one live credential per purpose. A rejected replacement leaves the
-- previous row 'active', which is what "left on the previous working
-- credential" means (design-api §4.6.3).
create unique index mailbox_credential_active_uk
    on mailbox_credential (mailbox_id, purpose)
    where status = 'active';

create index mailbox_credential_mailbox_idx
    on mailbox_credential (mailbox_id, purpose, status);

-- The DEK-rotation walk. Batched by workspace and key version.
create index mailbox_credential_keyver_idx
    on mailbox_credential (workspace_id, secret_key_id)
    where status in ('active','superseded');

-- The refresh sweep.
create index mailbox_credential_expiry_idx
    on mailbox_credential (expires_at)
    where status = 'active' and expires_at is not null;

comment on table mailbox_credential is
    'Mailbox passwords, app passwords, relay passwords and OAuth tokens. AAD binds each ciphertext to workspace_id || ''mailbox_credential'' || ''secret'' || id, so a row copied between mailboxes fails to decrypt.';

create table provider_tenant_credential (
    id                  uuid        primary key,
    workspace_id        uuid        not null
                            references workspace (id) on delete cascade,
    provider_tenant_id  uuid        not null
                            references provider_tenant (id) on delete cascade,
    purpose             text        not null
                            check (purpose in (
                                'oauth_client_secret','service_account_private_key',
                                'admin_refresh_token','certificate_private_key')),
    secret_ciphertext   bytea       not null
                            check (octet_length(secret_ciphertext) >= 17
                                   and octet_length(secret_ciphertext) <= 262144),
    secret_nonce        bytea       not null check (octet_length(secret_nonce) = 24),
    secret_key_id       text        not null,
    secret_alg          text        not null default 'xchacha20poly1305'
                            check (secret_alg in ('xchacha20poly1305')),
    version             integer     not null default 1 check (version >= 1),
    status              text        not null default 'active'
                            check (status in ('active','superseded','revoked','rejected')),
    fingerprint_sha256  text        check (fingerprint_sha256 is null or fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at          timestamptz,
    last_verified_at    timestamptz,
    created_by          uuid        references app_user (id) on delete set null,
    created_at          timestamptz not null default now(),
    revoked_at          timestamptz,

    constraint provider_tenant_credential_key_id_shape
        check (secret_key_id ~ '^v[0-9]{1,4}$')
);

create unique index provider_tenant_credential_active_uk
    on provider_tenant_credential (provider_tenant_id, purpose)
    where status = 'active';

create index provider_tenant_credential_keyver_idx
    on provider_tenant_credential (workspace_id, secret_key_id)
    where status in ('active','superseded');

-- --- probes -----------------------------------------------------------------
-- The eight-stage probe. Each stage is a row because "connection failed" is
-- useless at 200 rows (UX §2.4.5).

create table mailbox_probe (
    id                    uuid        primary key,
    workspace_id          uuid        not null
                              references workspace (id) on delete cascade,
    mailbox_id            uuid        not null
                              references mailbox (id) on delete cascade,
    kind                  text        not null
                              check (kind in ('connect','vitals','reauth','bulk_import','scheduled','recovery')),
    outcome               text        not null default 'running'
                              check (outcome in ('running','ok','partial','failed')),
    failing_stage         text,
    probe_send            boolean     not null default false,
    -- The stage-7 verdict is only meaningful from an external receiver. When
    -- the only available target is the same provider, this is false and the
    -- result cannot satisfy a hard gate (UX §2.4.5 stage 7, §2.5.1 G2).
    external_receiver     boolean     not null default false,
    seed_mailbox_id       uuid        references mailbox (id) on delete set null,
    authentication_results text,
    received_chain        text[]      not null default '{}',
    warnings              text[]      not null default '{}',
    job_id                uuid      references job (id) on delete set null,
    requested_by          uuid        references app_user (id) on delete set null,
    started_at            timestamptz not null default now(),
    finished_at           timestamptz,

    constraint mailbox_probe_external_needs_seed check (
        not external_receiver or seed_mailbox_id is not null
    )
);

create index mailbox_probe_mailbox_idx
    on mailbox_probe (mailbox_id, started_at desc);

create index mailbox_probe_workspace_idx
    on mailbox_probe (workspace_id, started_at desc);

create index mailbox_probe_failed_idx
    on mailbox_probe (workspace_id, failing_stage, started_at desc)
    where outcome = 'failed';

create table mailbox_probe_stage (
    id              uuid        primary key,
    workspace_id    uuid        not null
                        references workspace (id) on delete cascade,
    probe_id        uuid        not null
                        references mailbox_probe (id) on delete cascade,
    stage_no        smallint    not null check (stage_no between 1 and 8),
    stage_key       text        not null
                        check (stage_key in (
                            'dns_resolve','tcp_connect','tls_handshake','imap_auth',
                            'imap_capability','smtp_auth','placement_probe','sent_reread')),
    ok              boolean     not null,
    latency_ms      integer     check (latency_ms is null or latency_ms >= 0),
    -- Verbatim, because "the server's exact response line" is the whole point.
    -- The redactor drops any line following AUTH until the response code, so a
    -- credential is never written here.
    server_response text,
    error_code      text,
    detail          jsonb       not null default '{}'::jsonb,
    created_at      timestamptz not null default now()
);

create unique index mailbox_probe_stage_uk
    on mailbox_probe_stage (probe_id, stage_no);

create index mailbox_probe_stage_failed_idx
    on mailbox_probe_stage (workspace_id, stage_key, created_at desc)
    where not ok;

-- --- status history ---------------------------------------------------------
-- "Why is this mailbox not sending" must be answerable in one click
-- (research-deliverability §3.7). Every transition carries its reason code.

create table mailbox_status_transition (
    id             uuid        primary key,
    workspace_id   uuid        not null
                       references workspace (id) on delete cascade,
    mailbox_id     uuid        not null
                       references mailbox (id) on delete cascade,
    dimension      text        not null
                       check (dimension in ('status','warmup_state','readiness','circuit','rotation')),
    from_value     text,
    to_value       text        not null,
    reason_code    text        not null,
    reason_detail  text,
    evidence       jsonb       not null default '{}'::jsonb,
    actor_kind     text        not null default 'system'
                       check (actor_kind in ('user','api_key','system','job')),
    actor_user_id  uuid        references app_user (id) on delete set null,
    job_id         uuid      references job (id) on delete set null,
    occurred_at    timestamptz not null default now()
);

create index mailbox_status_transition_idx
    on mailbox_status_transition (mailbox_id, occurred_at desc);

create index mailbox_status_transition_workspace_idx
    on mailbox_status_transition (workspace_id, dimension, occurred_at desc);
