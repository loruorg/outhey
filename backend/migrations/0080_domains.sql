-- ---------------------------------------------------------------------------
-- 0080_domains.sql
-- Sending domains, the per-provider generated record set, and DKIM key material.
-- ---------------------------------------------------------------------------

create or replace function tp_current_workspace() returns uuid
    language sql stable parallel safe
    as $$ select nullif(current_setting('app.workspace_id', true), '')::uuid $$;

comment on function tp_current_workspace() is
    'Tenant context for RLS. NULL when unset OR reset-to-empty, so a missing SET LOCAL yields zero rows rather than a cast error.';

-- --- catalogue: DNS record kinds -------------------------------------------
-- A lookup table rather than an enum: BIMI/VMC, ARC and MTA-STS variants are
-- still moving, and each kind carries data (its RFC, its default TTL advice,
-- whether it is merged rather than replaced) that an enum cannot hold.

create table dns_record_kind (
    key               text        primary key
                          check (key ~ '^[a-z][a-z0-9_]{1,39}$'),
    label             text        not null,
    dns_type          text        not null
                          check (dns_type in ('TXT','CNAME','MX','A','AAAA','HTTPS')),
    rfc               text,
    merge_semantics   text        not null default 'replace'
                          check (merge_semantics in ('replace','merge','append_only')),
    default_ttl_seconds integer   not null default 3600
                          check (default_ttl_seconds between 60 and 604800),
    applies_to_purpose text[]     not null default array['sending'],
    display_order     integer     not null default 100,
    active            boolean     not null default true
);

insert into dns_record_kind (key, label, dns_type, rfc, merge_semantics, default_ttl_seconds, applies_to_purpose, display_order) values
    ('mx',                        'MX',                          'MX',    'RFC 5321',  'replace',     3600, array['sending','bounce'],  10),
    ('spf',                       'SPF (TXT)',                   'TXT',   'RFC 7208',  'merge',       3600, array['sending','bounce'],  20),
    ('dkim',                      'DKIM public key (TXT)',       'TXT',   'RFC 6376',  'replace',     3600, array['sending'],           30),
    ('dkim_cname',                'DKIM CNAME (provider-hosted)','CNAME', 'RFC 6376',  'replace',     3600, array['sending'],           31),
    ('dmarc',                     'DMARC (TXT)',                 'TXT',   'RFC 9989',  'replace',     3600, array['sending'],           40),
    ('dmarc_report_authorization','DMARC external report auth',  'TXT',   'RFC 9989',  'replace',     3600, array['sending'],           41),
    ('tracking_cname',            'Tracking host CNAME',         'CNAME', null,        'replace',      300, array['tracking'],          50),
    ('bounce_cname',              'Bounce/return-path CNAME',    'CNAME', 'RFC 3464',  'replace',     3600, array['bounce'],            55),
    ('mta_sts_txt',               'MTA-STS policy pointer (TXT)','TXT',   'RFC 8461',  'replace',      300, array['sending'],           60),
    ('mta_sts_policy',            'MTA-STS policy (HTTPS)',      'HTTPS', 'RFC 8461',  'replace',      300, array['sending'],           61),
    ('tls_rpt',                   'TLS-RPT (TXT)',               'TXT',   'RFC 8460',  'replace',     3600, array['sending'],           70),
    ('bimi',                      'BIMI (TXT)',                  'TXT',   'BIMI draft','replace',     3600, array['sending'],           80),
    ('ptr',                       'Reverse DNS / PTR',           'A',     'RFC 1912',  'replace',     3600, array['sending'],           90);

-- --- catalogue: resolvers used for verification -----------------------------
-- design-ux-flows §2.3.3: three resolvers, all configurable, individually
-- disableable, all disabled under OUTHEY_OFFLINE.

create table dns_resolver (
    key                text        primary key
                           check (key ~ '^[a-z][a-z0-9_-]{1,31}$'),
    label              text        not null,
    address            inet,                       -- null = use the host resolver
    port               integer     not null default 53
                           check (port between 1 and 65535),
    is_public          boolean     not null default true,
    enabled            boolean     not null default true,
    queries_per_second numeric(6,2) not null default 10.00
                           check (queries_per_second > 0),
    supports_dnssec    boolean     not null default true,
    notes              text,
    display_order      integer     not null default 100
);

insert into dns_resolver (key, label, address, is_public, enabled, queries_per_second, display_order) values
    ('system',     'This instance''s configured resolver', null,          false, true, 50.00, 10),
    ('cloudflare', 'Cloudflare 1.1.1.1',                   '1.1.1.1',     true,  true, 10.00, 20),
    ('google',     'Google 8.8.8.8',                       '8.8.8.8',     true,  true, 10.00, 30),
    ('quad9',      'Quad9 9.9.9.9',                        '9.9.9.9',     true,  false, 10.00, 40);

-- --- domain -----------------------------------------------------------------

create table domain (
    id                        uuid        primary key,
    workspace_id              uuid        not null
                                  references workspace (id) on delete cascade,
    domain                    text        not null
                                  check (length(domain) between 3 and 253
                                         and domain = lower(domain)
                                         and domain !~ '[[:space:]]'
                                         and domain not like '%.'),
    -- eTLD+1 from the bundled PSL. Stored, not derived at query time: the DMARC
    -- tree walk (RFC 9989) and the tracking-subdomain rule both need it hot.
    registrable_domain        text        not null,
    purpose                   text        not null default 'sending'
                                  check (purpose in ('sending','tracking','bounce','other')),
    -- Which generator produced the record set. 'other' means the operator
    -- supplies MX themselves; we never invent an MX we cannot know (UX §2.3.2).
    provider_preset           text        not null default 'other'
                                  check (provider_preset in ('google_workspace','microsoft_365','own_mta','relay','other')),
    provider_tenant_id        uuid,       -- FK added in 0083 (declaration order)
    dns_host                  text,       -- 'cloudflare' | 'route53' | 'rfc2136' | null = manual
    status                    text        not null default 'unchecked'
                                  check (status in ('unchecked','pass','warn','fail')),
    -- Continuous re-checking cadence (UX §2.3.3): fast 30s for 10 min after an
    -- edit, medium 2 min for an hour, slow 15 min thereafter.
    auto_check_enabled        boolean     not null default true,
    check_cadence             text        not null default 'fast'
                                  check (check_cadence in ('fast','medium','slow','paused')),
    check_cadence_until       timestamptz,
    next_check_at             timestamptz not null default now(),
    last_check_run_id         uuid,       -- FK added in 0081
    last_checked_at           timestamptz,
    -- DMARC policy ladder, gated on the operator's OWN aggregate reports.
    dmarc_ladder_stage        text        not null default 'none'
                                  check (dmarc_ladder_stage in ('none','quarantine_25','quarantine_50','quarantine_100','reject')),
    dmarc_ladder_target       text
                                  check (dmarc_ladder_target is null
                                         or dmarc_ladder_target in ('none','quarantine_25','quarantine_50','quarantine_100','reject')),
    dmarc_ladder_gate_days    integer     not null default 0
                                  check (dmarc_ladder_gate_days >= 0),
    dmarc_ladder_gate_required integer    not null default 14
                                  check (dmarc_ladder_gate_required >= 0),
    dmarc_ladder_blocked_reason text,
    dmarc_ladder_advanced_at  timestamptz,
    spf_qualifier             text        not null default '~all'
                                  check (spf_qualifier in ('~all','-all','?all')),
    -- Populated the first time any mailbox on this domain sends. Gates the
    -- "measured ramp skip" refusal for domains under 30 days old (UX §2.5.2).
    first_send_at             timestamptz,
    verified_at               timestamptz,
    created_by                uuid        references app_user (id) on delete set null,
    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),
    deleted_at                timestamptz,

    constraint domain_ladder_target_ge_stage check (
        dmarc_ladder_target is null
        or array_position(array['none','quarantine_25','quarantine_50','quarantine_100','reject'], dmarc_ladder_target)
           >= array_position(array['none','quarantine_25','quarantine_50','quarantine_100','reject'], dmarc_ladder_stage)
    )
);

create unique index domain_workspace_name_uk
    on domain (workspace_id, domain)
    where deleted_at is null;

create index domain_workspace_status_idx
    on domain (workspace_id, status, domain)
    where deleted_at is null;

-- The re-check scheduler's only query: "which domains are due?". Partial so it
-- stays small regardless of how many domains are parked or deleted.
create index domain_due_check_idx
    on domain (next_check_at)
    where auto_check_enabled and deleted_at is null;

create index domain_registrable_idx
    on domain (workspace_id, registrable_domain)
    where deleted_at is null;

comment on column domain.registrable_domain is
    'eTLD+1 from the bundled Public Suffix List. The PSL is never fetched at runtime (research-deliverability §1.4).';

-- --- DKIM keys --------------------------------------------------------------
-- The most sensitive rows in the database. See §4 of this document for the
-- full protection statement; the DDL below implements it.

create table domain_dkim_key (
    id                      uuid        primary key,
    workspace_id            uuid        not null
                                references workspace (id) on delete cascade,
    domain_id               uuid        not null
                                references domain (id) on delete cascade,
    selector                text        not null
                                check (selector ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    algorithm               text        not null default 'rsa'
                                check (algorithm in ('rsa','ed25519')),
    bits                    integer
                                check (bits is null or bits in (1024, 2048, 4096)),
    -- Public half. Safe to return; it is published in DNS by definition.
    public_key              text        not null,                     -- base64 SPKI
    public_txt              text        not null,                     -- 'v=DKIM1; k=rsa; h=sha256; p=...'
    split_txt               text[]      not null default '{}',        -- pre-split into 255-octet strings
    -- Private half. Present only when we generated or imported the key.
    private_key_ciphertext  bytea,
    private_key_nonce       bytea,
    private_key_key_id      text,
    private_key_alg         text,
    key_origin              text        not null
                                check (key_origin in ('generated_here','provider_managed','operator_imported')),
    -- Four-state rotation ladder (UX §2.3.2). Transitions are enforced by
    -- trigger below, because rotation performed out of order drops mail.
    rotation_state          text        not null default 'generating'
                                check (rotation_state in ('generating','published_pending','verified','active','retiring','retired','revoked')),
    published_seen_at       timestamptz,
    verified_at             timestamptz,
    activated_at            timestamptz,
    -- TTL-aware wait: cannot cut over before this instant, computed from the
    -- observed TTL of the previous record.
    cutover_not_before      timestamptz,
    retire_after            timestamptz,
    retired_at              timestamptz,
    revoked_at              timestamptz,
    revoked_reason          text,
    previous_key_id         uuid        references domain_dkim_key (id) on delete set null,
    created_by              uuid        references app_user (id) on delete set null,
    created_at              timestamptz not null default now(),
    updated_at              timestamptz not null default now(),

    constraint dkim_private_all_or_none check (
        num_nonnulls(private_key_ciphertext, private_key_nonce, private_key_key_id, private_key_alg) in (0, 4)
    ),
    constraint dkim_private_nonce_len check (
        private_key_nonce is null or octet_length(private_key_nonce) = 24
    ),
    constraint dkim_private_ct_len check (
        private_key_ciphertext is null or octet_length(private_key_ciphertext) >= 17
    ),
    constraint dkim_private_alg_known check (
        private_key_alg is null or private_key_alg in ('xchacha20poly1305')
    ),
    -- We hold a private half iff we are the signer.
    constraint dkim_origin_matches_material check (
        (key_origin in ('generated_here','operator_imported') and private_key_ciphertext is not null)
        or (key_origin = 'provider_managed' and private_key_ciphertext is null)
    ),
    constraint dkim_rsa_has_bits check (
        (algorithm = 'rsa' and bits is not null) or (algorithm = 'ed25519' and bits is null)
    ),
    -- MERGE FIX: design-ops-security §10.2.5 rejects per-workspace DEKs for v1,
    -- so `workspace_dek` does not exist. `private_key_key_id` is the master-key
    -- version string from TP_ENCRYPTION_KEY ('v1', 'v2', …) — still a key id, so
    -- rotation is still auditable by an indexed equality; just not a FK.
    constraint dkim_private_key_id_shape check (
        private_key_key_id is null or private_key_key_id ~ '^v[0-9]{1,4}$')
);

create unique index domain_dkim_key_selector_uk
    on domain_dkim_key (domain_id, selector);

-- At most one signing key per domain at a time. The rotation ladder exists
-- precisely so that "active" is never ambiguous.
create unique index domain_dkim_key_one_active_uk
    on domain_dkim_key (domain_id)
    where rotation_state = 'active';

create index domain_dkim_key_workspace_idx
    on domain_dkim_key (workspace_id, domain_id, rotation_state);

-- Drives the DEK-rotation walk: "which secrets are still on a retired key?".
create index domain_dkim_key_keyver_idx
    on domain_dkim_key (workspace_id, private_key_key_id)
    where private_key_ciphertext is not null;

comment on column domain_dkim_key.private_key_ciphertext is
    'XChaCha20-Poly1305(DEK, nonce, AAD = workspace_id || ''domain_dkim_key'' || ''private_key'' || id). Never SELECTed except by tp_db::repo::domain::load_signing_key. Not granted to the analytics role.';

-- Rotation ordering, enforced in the database rather than in a service.
create table dkim_rotation_transition (
    from_state text not null,
    to_state   text not null,
    primary key (from_state, to_state)
);

insert into dkim_rotation_transition (from_state, to_state) values
    ('generating',        'published_pending'),
    ('generating',        'revoked'),
    ('published_pending', 'verified'),
    ('published_pending', 'revoked'),
    ('verified',          'active'),
    ('verified',          'revoked'),
    ('active',            'retiring'),
    ('active',            'revoked'),
    ('retiring',          'retired'),
    ('retiring',          'active'),          -- roll back a cutover that broke
    ('retiring',          'revoked'),
    ('retired',           'revoked');

create or replace function tp_dkim_rotation_guard() returns trigger
    language plpgsql
as $$
begin
    if new.rotation_state = old.rotation_state then
        return new;
    end if;
    if not exists (
        select 1 from dkim_rotation_transition
         where from_state = old.rotation_state and to_state = new.rotation_state
    ) then
        raise exception
            'dkim rotation: refusing % -> % for selector % (out of order)',
            old.rotation_state, new.rotation_state, old.selector
            using errcode = 'check_violation';
    end if;
    if new.rotation_state = 'active'
       and new.cutover_not_before is not null
       and now() < new.cutover_not_before then
        raise exception
            'dkim rotation: refusing cutover before % (previous record TTL has not expired)',
            new.cutover_not_before
            using errcode = 'check_violation';
    end if;
    return new;
end;
$$;

create trigger domain_dkim_key_rotation_guard
    before update of rotation_state on domain_dkim_key
    for each row execute function tp_dkim_rotation_guard();

-- --- generated record set ---------------------------------------------------

create table domain_record_expectation (
    id               uuid        primary key,
    workspace_id     uuid        not null
                         references workspace (id) on delete cascade,
    domain_id        uuid        not null
                         references domain (id) on delete cascade,
    record_kind      text        not null
                         references dns_record_kind (key) on delete restrict,
    dns_type         text        not null
                         check (dns_type in ('TXT','CNAME','MX','A','AAAA','HTTPS')),
    host             text        not null,      -- FQDN, not the registrar's '@' shorthand
    value            text        not null,
    split_value      text[]      not null default '{}',
    ttl_seconds      integer
                         check (ttl_seconds is null or ttl_seconds between 60 and 604800),
    mx_priority      integer
                         check (mx_priority is null or mx_priority between 0 and 65535),
    source           text        not null default 'generated'
                         check (source in ('generated','operator_supplied','provider_console')),
    managed_by       text        not null default 'operator_manual'
                         check (managed_by in ('operator_manual','dns_provider_api')),
    -- SPF is merged, never replaced: two SPF records at one apex make SPF fail
    -- outright (UX §2.3.2). The merge policy lives on the row so the diff-before-
    -- write path reads it rather than special-casing on record_kind.
    merge_policy     text        not null default 'replace'
                         check (merge_policy in ('replace','merge','append_only')),
    required         boolean     not null default true,
    dkim_key_id      uuid        references domain_dkim_key (id) on delete set null,
    generated_from   jsonb       not null default '{}'::jsonb,   -- preset, tenant token, inputs
    display_order    integer     not null default 100,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),
    retired_at       timestamptz,

    constraint expectation_mx_priority check (
        (dns_type = 'MX') = (mx_priority is not null)
    ),
    constraint expectation_dkim_link check (
        dkim_key_id is null or record_kind in ('dkim','dkim_cname')
    )
);

create unique index domain_record_expectation_uk
    on domain_record_expectation (domain_id, record_kind, host, value)
    where retired_at is null;

create index domain_record_expectation_domain_idx
    on domain_record_expectation (domain_id, display_order)
    where retired_at is null;

create index domain_record_expectation_workspace_idx
    on domain_record_expectation (workspace_id, record_kind)
    where retired_at is null;

-- Dedupe of live verification across domains sharing a value (UX §2.3.3
-- "dedupe by (name, type)") is a query on this index, not a separate table.
create index domain_record_expectation_hostkind_idx
    on domain_record_expectation (host, dns_type)
    where retired_at is null;

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('dns_record_kind',
     'Seeded catalogue of DNS record kinds, identical for every tenant.'),
    ('dns_resolver',
     'Instance-level resolver set used by the DNS checker.'),
    ('dkim_rotation_transition',
     'Global (from_state, to_state) rule set for the DKIM rotation ladder; two text columns, no tenant data.');
