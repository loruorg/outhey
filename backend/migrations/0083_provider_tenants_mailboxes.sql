-- ---------------------------------------------------------------------------
-- 0083_provider_tenants_mailboxes.sql
-- ---------------------------------------------------------------------------

-- The two enums SPEC §3.3 fixes. Nothing else in this slice is a native enum.
create type mailbox_status as enum (
    'setup_pending', 'active', 'paused', 'needs_reauth',
    'connection_error', 'dns_error', 'disconnected'
);

create type mailbox_warmup_state as enum (
    'disabled', 'paused', 'ramping', 'active', 'degraded'
);

-- --- provider tenant --------------------------------------------------------
-- One Google Workspace or Microsoft 365 tenant. N per workspace. Every
-- OAuth-at-scale statement in the product is per tenant (UX §2.4.1).

create table provider_tenant (
    id                        uuid        primary key,
    workspace_id              uuid        not null
                                  references workspace (id) on delete cascade,
    kind                      text        not null
                                  check (kind in ('google_workspace','microsoft_365')),
    display_name              text        not null
                                  check (length(display_name) between 1 and 120),
    primary_domain            text
                                  check (primary_domain is null or primary_domain = lower(primary_domain)),
    external_tenant_id        text,       -- Azure tenant GUID / Google customer id
    mechanism                 text        not null default 'per_user_oauth'
                                  check (mechanism in ('per_user_oauth','domain_wide_delegation','application_permissions')),
    connect_state             text        not null default 'unconfigured'
                                  check (connect_state in ('unconfigured','awaiting_admin','verifying','connected','error','revoked')),
    connect_state_reason      text,
    requested_scopes          text[]      not null default '{}',
    granted_scopes            text[]      not null default '{}',
    oauth_client_id           text,
    service_account_client_id text,
    service_account_email     text,
    -- Directory listing for the bulk connect flow.
    user_count                integer     check (user_count is null or user_count >= 0),
    last_directory_sync_at    timestamptz,
    directory_sync_cursor     text,
    -- Detected, never assumed (UX §2.4.3): New-ApplicationAccessPolicy is being
    -- superseded by Exchange Online RBAC for Applications, and pinning the
    -- generated one-liner to a deprecating cmdlet fails silently on new tenants.
    access_policy_mechanism   text
                                  check (access_policy_mechanism is null
                                         or access_policy_mechanism in ('application_access_policy','exchange_rbac_for_apps','unknown')),
    access_policy_group       text,
    -- Named tenant traps, recorded rather than collapsed into "auth failed".
    detected_traps            text[]      not null default '{}',
    smtp_client_auth_state    text
                                  check (smtp_client_auth_state is null
                                         or smtp_client_auth_state in ('enabled','disabled_org','disabled_mailbox','unknown')),
    -- Domain-wide delegation and application permissions are extremely powerful
    -- credentials. The operator must have been shown, and acknowledged, what
    -- the credential can do before it is usable (UX §2.4.3).
    blast_radius_ack_at       timestamptz,
    blast_radius_ack_by       uuid        references app_user (id) on delete set null,
    last_error                jsonb,
    last_verified_at          timestamptz,
    created_by                uuid        references app_user (id) on delete set null,
    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),
    deleted_at                timestamptz,

    constraint provider_tenant_privileged_needs_ack check (
        mechanism = 'per_user_oauth'
        or connect_state <> 'connected'
        or blast_radius_ack_at is not null
    ),
    constraint provider_tenant_ack_pair check (
        (blast_radius_ack_at is null) = (blast_radius_ack_by is null)
    )
);

create unique index provider_tenant_external_uk
    on provider_tenant (workspace_id, kind, external_tenant_id)
    where deleted_at is null and external_tenant_id is not null;

create unique index provider_tenant_name_uk
    on provider_tenant (workspace_id, lower(display_name))
    where deleted_at is null;

create index provider_tenant_workspace_idx
    on provider_tenant (workspace_id, connect_state)
    where deleted_at is null;

alter table domain
    add constraint domain_provider_tenant_fk
    foreign key (provider_tenant_id) references provider_tenant (id) on delete set null;

create index domain_provider_tenant_idx
    on domain (provider_tenant_id)
    where provider_tenant_id is not null and deleted_at is null;

-- --- mailbox ----------------------------------------------------------------

create table mailbox (
    id                        uuid        primary key,
    workspace_id              uuid        not null
                                  references workspace (id) on delete cascade,
    domain_id                 uuid        references domain (id) on delete set null,
    provider_tenant_id        uuid        references provider_tenant (id) on delete set null,
    tracking_domain_id        uuid        references tracking_domain (id) on delete set null,

    email                     text        not null
                                  check (length(email) between 3 and 320
                                         and email like '%@%'
                                         and email !~ '[[:space:]]'
                                         and email !~ '[[:cntrl:]]'),
    email_normalised          text        generated always as (lower(email)) stored,

    provider                  text        not null
                                  check (provider in ('google_oauth','google_app_password','microsoft_oauth','imap_smtp','smtp_relay_imap')),
    status                    mailbox_status not null default 'setup_pending',
    -- Machine reason, from a closed catalogue the API renders as status_detail.
    status_reason             text
                                  check (status_reason is null or status_reason in (
                                      'smtp_auth_failed','imap_auth_failed','oauth_refresh_failed','oauth_revoked',
                                      'imap_unreachable','smtp_unreachable','tls_failure','port_blocked',
                                      'dmarc_missing','dkim_failing','spf_failing','bounce_threshold',
                                      'complaint_threshold','policy_rejection_threshold','blocklisted',
                                      'quota_exceeded','provider_throttled','operator_paused','tenant_revoked')),
    status_detail             jsonb       not null default '{}'::jsonb,  -- includes provider_message verbatim
    status_changed_at         timestamptz not null default now(),

    -- Orthogonal facts, not status values (see §0.2 of this document).
    enabled_for_campaigns     boolean     not null default true,
    retired_at                timestamptz,
    retired_reason            text,
    cooling_until             timestamptz,
    cooling_reason            text,

    sender_first_name         text
                                  check (sender_first_name is null
                                         or (length(sender_first_name) <= 60 and sender_first_name !~ '[\r\n]')),
    sender_last_name          text
                                  check (sender_last_name is null
                                         or (length(sender_last_name) <= 60 and sender_last_name !~ '[\r\n]')),
    reply_to                  text
                                  check (reply_to is null or (reply_to like '%@%' and reply_to !~ '[\r\n]')),
    signature_html            text
                                  check (signature_html is null or octet_length(signature_html) <= 65536),
    avatar_url                text,

    -- Sending limits. Warmup volume is reserved off the top and never counts
    -- against this number (design-api §4.9.1, research-deliverability §4.6).
    daily_campaign_limit      integer     not null default 50
                                  check (daily_campaign_limit between 0 and 2000),
    min_gap_across_campaigns_minutes integer not null default 1
                                  check (min_gap_across_campaigns_minutes between 0 and 1440),
    max_recipients_per_message integer    not null default 1
                                  check (max_recipients_per_message between 1 and 100),
    send_window_timezone      text        not null default 'UTC',

    warmup_state              mailbox_warmup_state not null default 'disabled',
    tags                      text[]      not null default '{}'
                                  check (cardinality(tags) <= 20),

    -- Connection facts.
    imap_host                 text,
    imap_port                 integer     check (imap_port is null or imap_port between 1 and 65535),
    imap_security             text        check (imap_security is null or imap_security in ('tls','starttls','none')),
    imap_username             text,
    smtp_host                 text,
    smtp_port                 integer     check (smtp_port is null or smtp_port between 1 and 65535),
    smtp_security             text        check (smtp_security is null or smtp_security in ('tls','starttls','none')),
    smtp_username             text,
    relay_provider            text        check (relay_provider is null or relay_provider in ('sendgrid','mailgun','ses','postmark','generic')),
    relay_host                text,
    relay_port                integer     check (relay_port is null or relay_port between 1 and 65535),
    relay_security            text        check (relay_security is null or relay_security in ('tls','starttls','none')),
    relay_username            text,
    relay_region              text,
    allow_insecure_transport  boolean     not null default false,
    tls_pin_sha256            text        check (tls_pin_sha256 is null or tls_pin_sha256 ~ '^[0-9a-f]{64}$'),
    discovery_method          text        check (discovery_method is null or discovery_method in ('operator','mx_table','srv','autoconfig','autodiscover','probe')),

    -- Observed capabilities, cached from the probe. Drive IDLE vs poll and the
    -- CONDSTORE incremental path.
    imap_capabilities         text[]      not null default '{}',
    imap_idle_supported       boolean,
    imap_condstore_supported  boolean,
    imap_move_supported       boolean,
    smtp_esmtp                text[]      not null default '{}',
    smtp_max_message_bytes    integer,
    supports_verp             boolean,    -- false on OAuth-sent Gmail/Microsoft; drives §2.9.6 matching rungs
    esp                       text,       -- 'google' | 'microsoft' | 'zoho' | ... from MX
    mx_host                   text,
    egress_ip                 inet,       -- last observed sending IP, for PTR and DNSBL checks

    -- Per-mailbox circuit breaker (design-backend §10.6). On the row so it
    -- survives a restart and is visible in the UI rather than hidden in memory.
    circuit_state             text        not null default 'closed'
                                  check (circuit_state in ('closed','open','half_open')),
    circuit_failure_count     integer     not null default 0 check (circuit_failure_count >= 0),
    circuit_opened_at         timestamptz,
    circuit_reopen_at         timestamptz,

    oauth_scopes              text[]      not null default '{}',
    oauth_expires_at          timestamptz,
    oauth_state_ref           text,

    connected_at              timestamptz,
    last_success_at           timestamptz,
    last_error                jsonb,
    last_probe_at             timestamptz,
    next_probe_at             timestamptz,
    first_send_at             timestamptz,
    ramp_started_on           date,

    created_by                uuid        references app_user (id) on delete set null,
    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),
    deleted_at                timestamptz,

    -- IMAP is mandatory for every provider: reply detection, bounce capture and
    -- warmup rescue all read the mailbox (design-api §4.7.3).
    constraint mailbox_imap_required check (
        status = 'setup_pending' or imap_host is not null
    ),
    constraint mailbox_smtp_or_relay check (
        provider <> 'imap_smtp' or status = 'setup_pending' or smtp_host is not null
    ),
    constraint mailbox_relay_fields check (
        (provider = 'smtp_relay_imap') = (relay_provider is not null)
    ),
    -- Plaintext transport is only ever allowed against a private-range host.
    constraint mailbox_insecure_requires_optin check (
        (imap_security is distinct from 'none' and smtp_security is distinct from 'none')
        or allow_insecure_transport
    ),
    constraint mailbox_retired_pair check (
        (retired_at is null) or (retired_reason is not null)
    ),
    constraint mailbox_tenant_provider check (
        provider_tenant_id is null or provider in ('google_oauth','microsoft_oauth')
    )
);

create unique index mailbox_workspace_email_uk
    on mailbox (workspace_id, email_normalised)
    where deleted_at is null;

-- The rotation hot path. Every predicate in §0.2's sendable definition is here
-- so the planner reads one small partial index instead of filtering the estate.
create index mailbox_sendable_idx
    on mailbox (workspace_id, domain_id, id)
    where deleted_at is null
      and retired_at is null
      and enabled_for_campaigns
      and status = 'active';

-- The estate table: filter by status / provider / tenant / domain, sort by email.
create index mailbox_estate_idx
    on mailbox (workspace_id, status, email_normalised)
    where deleted_at is null;

create index mailbox_domain_idx
    on mailbox (domain_id)
    where deleted_at is null;

create index mailbox_tenant_idx
    on mailbox (provider_tenant_id)
    where deleted_at is null and provider_tenant_id is not null;

create index mailbox_tracking_domain_idx
    on mailbox (tracking_domain_id)
    where deleted_at is null and tracking_domain_id is not null;

create index mailbox_tags_idx
    on mailbox using gin (tags);

create index mailbox_warmup_state_idx
    on mailbox (workspace_id, warmup_state)
    where deleted_at is null and warmup_state <> 'disabled';

-- The reconnection sweep: "any OAuth token within 24h of expiry" (UX §2.4.6).
create index mailbox_oauth_expiry_idx
    on mailbox (oauth_expires_at)
    where deleted_at is null and oauth_expires_at is not null;

-- The probe scheduler and the reauth banner.
create index mailbox_due_probe_idx
    on mailbox (next_probe_at)
    where deleted_at is null and next_probe_at is not null;

create index mailbox_needs_attention_idx
    on mailbox (workspace_id, status_changed_at desc)
    where deleted_at is null
      and status in ('needs_reauth','connection_error','dns_error','disconnected');

-- Free-text search over address and sender name for the estate `q` filter.
-- `array_to_string` is only STABLE, so tags cannot join this expression; the
-- GIN index on `tags` above serves the tag half of `q` with a separate OR term.
create index mailbox_search_idx
    on mailbox using gin (
        to_tsvector('simple',
            coalesce(email, '') || ' ' ||
            coalesce(sender_first_name, '') || ' ' ||
            coalesce(sender_last_name, ''))
    );

alter table blocklist_check
    add constraint blocklist_check_mailbox_fk
    foreign key (mailbox_id) references mailbox (id) on delete set null;

alter table blocklist_listing
    add constraint blocklist_listing_mailbox_fk
    foreign key (mailbox_id) references mailbox (id) on delete set null;

create index blocklist_listing_mailbox_idx
    on blocklist_listing (mailbox_id)
    where mailbox_id is not null and cleared_at is null;

-- Guard: a tracking domain must be a subdomain of a sending domain in the same
-- workspace. The textual half of the rule lives in the API; the structural half
-- is that both rows are reachable from the same workspace_id, asserted here.
create or replace function tp_mailbox_tracking_domain_guard() returns trigger
    language plpgsql
as $$
declare
    td_workspace uuid;
begin
    if new.tracking_domain_id is null then
        return new;
    end if;
    select workspace_id into td_workspace
      from tracking_domain where id = new.tracking_domain_id;
    if td_workspace is distinct from new.workspace_id then
        raise exception 'tracking_domain % does not belong to workspace %',
            new.tracking_domain_id, new.workspace_id
            using errcode = 'foreign_key_violation';
    end if;
    return new;
end;
$$;

create trigger mailbox_tracking_domain_guard
    before insert or update of tracking_domain_id, workspace_id on mailbox
    for each row execute function tp_mailbox_tracking_domain_guard();

-- --- aliases ----------------------------------------------------------------

create table mailbox_alias (
    id                uuid        primary key,
    workspace_id      uuid        not null
                          references workspace (id) on delete cascade,
    mailbox_id        uuid        not null
                          references mailbox (id) on delete cascade,
    email             text        not null
                          check (length(email) between 3 and 320 and email like '%@%' and email !~ '[[:space:]]'),
    email_normalised  text        generated always as (lower(email)) stored,
    sender_first_name text        check (sender_first_name is null or (length(sender_first_name) <= 60 and sender_first_name !~ '[\r\n]')),
    sender_last_name  text        check (sender_last_name is null or (length(sender_last_name) <= 60 and sender_last_name !~ '[\r\n]')),
    verified          boolean     not null default false,
    verified_at       timestamptz,
    verification_method text      check (verification_method is null or verification_method in ('provider_send_as','probe_send','operator_asserted')),
    created_by        uuid        references app_user (id) on delete set null,
    created_at        timestamptz not null default now(),
    deleted_at        timestamptz,

    constraint mailbox_alias_verified_pair check ((verified) = (verified_at is not null))
);

create unique index mailbox_alias_uk
    on mailbox_alias (mailbox_id, email_normalised)
    where deleted_at is null;

-- An address is one identity per workspace, whether it is a mailbox or an alias.
create unique index mailbox_alias_workspace_uk
    on mailbox_alias (workspace_id, email_normalised)
    where deleted_at is null;

create index mailbox_alias_mailbox_idx
    on mailbox_alias (mailbox_id)
    where deleted_at is null;
