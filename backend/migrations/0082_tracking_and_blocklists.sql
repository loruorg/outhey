-- ---------------------------------------------------------------------------
-- 0082_tracking_and_blocklists.sql
-- ---------------------------------------------------------------------------

create table tracking_domain (
    id                       uuid        primary key,
    workspace_id             uuid        not null
                                 references workspace (id) on delete cascade,
    -- Not nullable: a tracking host MUST be a subdomain of a sending domain in
    -- this workspace (design-api §4.8.7). The FK is the structural half of that
    -- rule; the label check below is the textual half.
    domain_id                uuid        not null
                                 references domain (id) on delete restrict,
    hostname                 text        not null
                                 check (hostname = lower(hostname)
                                        and length(hostname) between 4 and 253
                                        and hostname !~ '[[:space:]]'),
    state                    text        not null default 'pending_dns'
                                 check (state in ('pending_dns','dns_ok','issuing_cert','active','renewing','renewal_failing','failed')),
    state_reason             text,
    record_type              text        not null default 'CNAME'
                                 check (record_type in ('CNAME','A','AAAA')),
    expected_target          text        not null,
    -- Served at /.well-known/tp-tracking-verification. Proves the record
    -- reaches THIS instance, which DNS alone cannot.
    verification_token       text        not null
                                 check (length(verification_token) between 32 and 128),
    dns_verified_at          timestamptz,
    well_known_verified_at   timestamptz,
    last_verify_attempt_at   timestamptz,
    verification_failure_reason text,
    -- Certificate lifecycle. DNS-01 is only possible where a DNS provider
    -- credential exists; HTTP-01 otherwise (design-api §4.8.7).
    cert_mode                text        not null default 'acme_http01'
                                 check (cert_mode in ('acme_http01','acme_dns01','operator_terminated')),
    cert_state               text        not null default 'none'
                                 check (cert_state in ('none','issuing','issued','renewing','renewal_failing','expired','failed')),
    cert_issued_at           timestamptz,
    cert_expires_at          timestamptz,
    cert_serial              text,
    cert_issuer              text,
    cert_last_error          jsonb,
    cert_renewal_alert_sent_at timestamptz,
    -- Operator-terminated mode: what we actually observed on the wire, so the
    -- failure string can name the certificate the recipient will see.
    observed_cert_subject    text,
    observed_cert_sans       text[]      not null default '{}',
    observed_cert_expires_at timestamptz,
    -- Proxied-CNAME detection (UX §2.3.4). 'definite' when the answer is a
    -- CNAME to a known proxy hostname; 'advisory' when it is only an address-
    -- range match against the bundled, versioned CDN list.
    proxy_detected           boolean     not null default false,
    proxy_confidence         text
                                 check (proxy_confidence is null or proxy_confidence in ('definite','advisory')),
    proxy_observed_value     text,
    cdn_list_version         text,
    warm_in_warmup           boolean     not null default false,
    next_check_at            timestamptz not null default now(),
    created_by               uuid        references app_user (id) on delete set null,
    created_at               timestamptz not null default now(),
    updated_at               timestamptz not null default now(),
    deleted_at               timestamptz,

    constraint tracking_domain_proxy_confidence check (
        proxy_detected = (proxy_confidence is not null)
    ),
    constraint tracking_domain_active_needs_cert check (
        state <> 'active' or cert_state in ('issued','renewing')
    )
);

-- Instance-wide, not per workspace: one ACME certificate exists per hostname,
-- so two workspaces cannot both own it. This is a deliberate cross-tenant
-- uniqueness; the API returns 409 without disclosing the other workspace.
create unique index tracking_domain_hostname_uk
    on tracking_domain (hostname)
    where deleted_at is null;

create index tracking_domain_workspace_idx
    on tracking_domain (workspace_id, state)
    where deleted_at is null;

create index tracking_domain_domain_idx
    on tracking_domain (domain_id)
    where deleted_at is null;

create index tracking_domain_due_idx
    on tracking_domain (next_check_at)
    where deleted_at is null and state <> 'failed';

-- Renewal alerting fires 20 days before expiry, not on expiry day (UX §2.3.7).
create index tracking_domain_cert_expiry_idx
    on tracking_domain (cert_expires_at)
    where deleted_at is null and cert_state in ('issued','renewing','renewal_failing');

create table tracking_domain_check (
    id                 uuid        primary key,
    workspace_id       uuid        not null
                           references workspace (id) on delete cascade,
    tracking_domain_id uuid        not null
                           references tracking_domain (id) on delete cascade,
    kind               text        not null
                           check (kind in ('cname','well_known','certificate')),
    ok                 boolean     not null,
    observed_value     text,
    resolver_count     smallint    not null default 0 check (resolver_count >= 0),
    resolver_agreement smallint    not null default 0 check (resolver_agreement >= 0),
    http_status        integer,
    latency_ms         integer     check (latency_ms is null or latency_ms >= 0),
    finding_code       text        references dns_finding_code (code) on delete set null,
    error              text,
    checked_at         timestamptz not null default now(),

    constraint tracking_check_agreement_le_count check (resolver_agreement <= resolver_count)
);

create index tracking_domain_check_idx
    on tracking_domain_check (tracking_domain_id, kind, checked_at desc);

-- --- blocklist monitoring ---------------------------------------------------
-- Catalogue is instance-level and seeded with `enabled_by_default = false`
-- wherever the source's terms prohibit automated queries from shared
-- resolvers (SPEC §8.2 U-23). Nothing is queried that the operator did not
-- enable.

create table blocklist_source (
    key                          text        primary key
                                     check (key ~ '^[a-z][a-z0-9_-]{1,39}$'),
    label                        text        not null,
    zone                         text,                     -- DNSBL zone, null for http_api
    kind                         text        not null
                                     check (kind in ('ip','domain','uri')),
    query_method                 text        not null
                                     check (query_method in ('dnsbl','http_api')),
    weight                       text        not null default 'minor'
                                     check (weight in ('major','minor')),
    delisting_url                text,
    terms_url                    text,
    automated_queries_permitted  boolean     not null default false,
    enabled_by_default           boolean     not null default false,
    requires_api_key             boolean     not null default false,
    notes                        text,
    active                       boolean     not null default true,
    display_order                integer     not null default 100
);

insert into blocklist_source (key, label, zone, kind, query_method, weight, delisting_url, terms_url, automated_queries_permitted, enabled_by_default, requires_api_key, notes, display_order) values
 ('spamhaus_zen',   'Spamhaus ZEN',            'zen.spamhaus.org',     'ip',     'dnsbl',    'major', 'https://check.spamhaus.org/',            'https://www.spamhaus.org/organization/dnsblusage/', false, false, false, 'Public resolvers are blocked by Spamhaus. Requires the operator''s own resolver or a Data Query Service key; off until the operator confirms.', 10),
 ('spamhaus_dbl',   'Spamhaus DBL (domains)',  'dbl.spamhaus.org',     'domain', 'dnsbl',    'major', 'https://check.spamhaus.org/',            'https://www.spamhaus.org/organization/dnsblusage/', false, false, false, 'Same usage terms as ZEN.', 20),
 ('spamcop',        'SpamCop SCBL',            'bl.spamcop.net',       'ip',     'dnsbl',    'major', 'https://www.spamcop.net/bl.shtml',       'https://www.spamcop.net/fom-serve/cache/351.html',  false, false, false, 'Prohibits queries from shared/public resolvers.', 30),
 ('barracuda',      'Barracuda BRBL',          'b.barracudacentral.org','ip',    'dnsbl',    'minor', 'https://www.barracudacentral.org/rbl/removal-request', null,                                       false, false, false, 'Requires registration of the querying IP.', 40),
 ('sorbs',          'SORBS aggregate',         'dnsbl.sorbs.net',      'ip',     'dnsbl',    'minor', 'https://www.sorbs.net/',                 null,                                                true,  false, false, null, 50),
 ('uceprotect_l1',  'UCEPROTECT Level 1',      'dnsbl-1.uceprotect.net','ip',    'dnsbl',    'minor', 'https://www.uceprotect.net/en/rblcheck.php', null,                                            true,  false, false, 'Level 2 and 3 list entire ranges and are deliberately not offered.', 60),
 ('surbl',          'SURBL (URI)',             'multi.surbl.org',      'uri',    'dnsbl',    'minor', 'https://www.surbl.org/removal',          'https://www.surbl.org/usage-policy',                false, false, false, 'URI list: applies to link and tracking hosts, not to the sending IP.', 70),
 ('google_postmaster','Google Postmaster Tools','',                    'domain', 'http_api', 'major', null,                                     null,                                                true,  false, true,  'Operator connects their own Google Cloud project; not a blocklist as such, but the same monitoring surface.', 80);

create table workspace_blocklist_source (
    workspace_id  uuid        not null
                      references workspace (id) on delete cascade,
    source_key    text        not null
                      references blocklist_source (key) on delete cascade,
    enabled       boolean     not null default true,
    acknowledged_terms_at timestamptz,
    acknowledged_by uuid      references app_user (id) on delete set null,
    added_at      timestamptz not null default now(),
    primary key (workspace_id, source_key)
);

-- Every query result, retained. This is the evidence behind the
-- `blocklist_listings` health signal and gate G7.
create table blocklist_check (
    id             uuid        primary key,
    workspace_id   uuid        not null
                       references workspace (id) on delete cascade,
    source_key     text        not null
                       references blocklist_source (key) on delete restrict,
    target_kind    text        not null
                       check (target_kind in ('ip','domain','uri')),
    target         text        not null,
    domain_id      uuid        references domain (id) on delete set null,
    tracking_domain_id uuid    references tracking_domain (id) on delete set null,
    mailbox_id     uuid,                       -- FK added in 0083
    listed         boolean     not null,
    listing_code   text,                       -- the A record returned, e.g. 127.0.0.4
    listing_reason text,                       -- the TXT record returned, verbatim
    error          text,
    checked_at     timestamptz not null default now(),
    run_id         uuid        references dns_check_run (id) on delete set null
);

create index blocklist_check_target_idx
    on blocklist_check (workspace_id, target, checked_at desc);

create index blocklist_check_listed_idx
    on blocklist_check (workspace_id, checked_at desc)
    where listed;

create index blocklist_check_domain_idx
    on blocklist_check (domain_id, checked_at desc)
    where domain_id is not null;

-- Current open listings. Separate from the log because the health signal, the
-- gate and the `blocklist_listing_detected` webhook all read "is it listed
-- right now", which must not be a max(checked_at) scan of the log.
create table blocklist_listing (
    id               uuid        primary key,
    workspace_id     uuid        not null
                         references workspace (id) on delete cascade,
    source_key       text        not null
                         references blocklist_source (key) on delete restrict,
    target_kind      text        not null
                         check (target_kind in ('ip','domain','uri')),
    target           text        not null,
    domain_id        uuid        references domain (id) on delete set null,
    mailbox_id       uuid,                     -- FK added in 0083
    listing_code     text,
    listing_reason   text,
    delisting_url    text,                     -- snapshot, so history survives a catalogue edit
    first_listed_at  timestamptz not null default now(),
    last_seen_at     timestamptz not null default now(),
    cleared_at       timestamptz,
    notified_at      timestamptz
);

create unique index blocklist_listing_open_uk
    on blocklist_listing (workspace_id, source_key, target_kind, target)
    where cleared_at is null;

create index blocklist_listing_workspace_idx
    on blocklist_listing (workspace_id, cleared_at nulls first, last_seen_at desc);

create index blocklist_listing_target_idx
    on blocklist_listing (target)
    where cleared_at is null;

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('blocklist_source',
     'Seeded catalogue of public blocklists; per-workspace enablement lives in workspace_blocklist_source.');
