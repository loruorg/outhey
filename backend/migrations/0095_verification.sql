create table verification_result (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    lead_id            uuid        references lead (id) on delete cascade,
    -- Kept independently of lead_id so a verification of a bare address (POST /verification/check
    -- with no lead) is the same object, and so the result survives the lead's deletion for the
    -- provider-accuracy measurement below.
    email_normalized   text        not null,
    email_sha256       bytea       not null,

    status             text        not null,
    sub_status         text,
    -- The provider's own code, verbatim, next to our normalised status. A provider changing its
    -- taxonomy then becomes debuggable instead of a silent reclassification.
    provider_raw_code  text,
    tier               text        not null default 'local',
    provider_id        uuid,                                  -- FK added in §8
    provider_call_id   uuid,                                  -- ledger row, §8.4

    mx_found           boolean,
    smtp_check         text,
    role_address       boolean,
    disposable         boolean,
    free_provider      boolean,
    -- Names a Secure Email Gateway on the recipient domain; this is why catch_all was returned
    -- instead of a verdict (design-api §4.12.1).
    seg_detected       text,
    confidence         real,

    -- The verbatim provider payload. GET /verification/raw/{id} reads this row.
    raw_response       jsonb,
    raw_retained_until timestamptz,

    cost_amount        numeric(18,8) not null default 0,
    cost_currency      text,
    cost_source        text        not null default 'none',
    cache_hit          boolean     not null default false,
    latency_ms         integer,

    -- The bounce feedback loop (design-ux-flows §2.6.6). A hard bounce falsifies an earlier
    -- 'valid' assertion; days_to_falsification buckets it, so a February assertion that bounces
    -- in August is reported as list decay and not as provider error.
    falsified_at       timestamptz,
    falsified_by_bounce_id uuid,                              -- cross-slice, see §14
    -- Elapsed whole days. Deliberately computed from the interval rather than from
    -- (falsified_at::date - checked_at::date): a timestamptz-to-date cast is STABLE, not
    -- IMMUTABLE, because it depends on the session TimeZone, and Postgres rejects it in a
    -- generated column. Interval subtraction is immutable and is also the honest measure.
    days_to_falsification integer generated always as (
        case when falsified_at is null then null
             else greatest(0, floor(extract(epoch from (falsified_at - checked_at)) / 86400)::integer)
        end
    ) stored,

    checked_at         timestamptz not null default now(),
    constraint verification_result_pkey primary key (id),
    -- SPEC §3.3 fixes the verification result set; 'verification_failed' is the transport-level
    -- outcome design-api §4.11.1 adds, and it always carries credits_charged = 0.
    constraint verification_result_status_chk check (status in (
        'valid', 'invalid', 'risky', 'catch_all', 'unknown', 'verification_failed'
    )),
    constraint verification_result_sub_status_chk check (sub_status is null or sub_status in (
        'role', 'disposable', 'full_mailbox', 'low_confidence', 'greylisted',
        'accepts_all_recipients', 'no_mx', 'syntax', 'seg_detected'
    )),
    constraint verification_result_tier_chk check (tier in ('local', 'provider')),
    constraint verification_result_smtp_check_chk check (smtp_check is null or smtp_check in (
        'not_attempted', 'accepted', 'rejected', 'inconclusive'
    )),
    constraint verification_result_cost_source_chk check (cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint verification_result_currency_chk check (cost_currency is null or cost_currency ~ '^[a-z]{3}$'),
    constraint verification_result_cost_nonneg_chk check (cost_amount >= 0),
    -- No cost is recorded when an attempt fails (F-255, design-api §4.12.1).
    constraint verification_result_failed_free_chk check (
        status <> 'verification_failed' or cost_amount = 0
    ),
    -- A cache hit is by definition free.
    constraint verification_result_cache_free_chk check (cache_hit = false or cost_amount = 0),
    constraint verification_result_hash_len_chk check (octet_length(email_sha256) = 32),
    constraint verification_result_confidence_chk check (confidence is null or (confidence >= 0 and confidence <= 1)),
    -- SMTP probing is off by ship decision (SPEC §7.33). A stored 'accepted'/'rejected' is only
    -- legitimate when it came from a provider, never from our own local tier.
    constraint verification_result_no_local_probe_chk check (
        tier = 'provider' or smtp_check is null or smtp_check = 'not_attempted'
    )
);

-- "Re-verify what is missing or stale" — the default bulk scope. Never "all".
create index verification_result_latest_idx
    on verification_result (workspace_id, email_sha256, checked_at desc);
create index verification_result_lead_idx
    on verification_result (lead_id, checked_at desc) where lead_id is not null;
-- Instance-measured provider accuracy, bucketed by days between assertion and bounce.
create index verification_result_accuracy_idx
    on verification_result (workspace_id, provider_id, status, checked_at desc)
    where provider_id is not null;
create index verification_result_falsified_idx
    on verification_result (provider_id, days_to_falsification)
    where falsified_at is not null;
-- The raw-payload retention sweeper.
create index verification_result_raw_retention_idx
    on verification_result (raw_retained_until)
    where raw_response is not null;

create table disposable_domain (
    domain      text        not null,
    source      text        not null default 'shipped',
    added_at    timestamptz not null default now(),
    added_by_user_id uuid   references app_user (id) on delete set null,
    constraint disposable_domain_pkey primary key (domain),
    constraint disposable_domain_source_chk check (source in ('shipped', 'operator', 'provider')),
    constraint disposable_domain_shape_chk check (domain = lower(domain) and domain !~ '\s')
);

create index disposable_domain_source_idx on disposable_domain (source);

-- MX presence cached on the registrable domain, with a bounded resolver pool feeding it.
create table domain_mx_cache (
    domain          text        not null,
    has_mx          boolean     not null,
    mx_hosts        text[]      not null default '{}',
    -- A domain with no MX but an A/AAAA record still accepts mail per RFC 5321 §5.1.
    has_a_fallback  boolean     not null default false,
    -- Named so EMAIL_MX_MISSING can explain itself and so the SEG detection has a source.
    provider_hint   text,
    checked_at      timestamptz not null default now(),
    expires_at      timestamptz not null,
    lookup_error    text,
    constraint domain_mx_cache_pkey primary key (domain),
    constraint domain_mx_cache_shape_chk check (domain = lower(domain)),
    constraint domain_mx_cache_ttl_chk check (expires_at > checked_at)
);

create index domain_mx_cache_expiry_idx on domain_mx_cache (expires_at);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('disposable_domain',
     'Instance-level fact about the public internet; contains no tenant data.'),
    ('domain_mx_cache',
     'Instance-level DNS cache; contains no tenant data.');
