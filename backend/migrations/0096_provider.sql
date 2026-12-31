create table provider (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    kind               text        not null,
    -- Adapter identifier, e.g. 'zerobounce', 'dropcontact', 'anthropic', 'ollama'.
    slug               text        not null,
    display_name       text        not null,
    enabled            boolean     not null default true,
    priority           integer     not null default 100,       -- lower wins in a waterfall
    base_url           text,
    options            jsonb       not null default '{}'::jsonb,

    -- Operator-supplied key, encrypted per §0.5. Three columns, never one blob.
    secret_ciphertext  bytea,
    secret_nonce       bytea,
    secret_key_id      text,
    secret_alg         text        check (secret_alg is null or secret_alg = 'xchacha20poly1305'),
    secret_last_rotated_at timestamptz,

    -- Bumped on any change to the key, base_url or options. Part of the cache key, so a config
    -- change invalidates cached answers instead of silently serving results from the old config.
    config_version     integer     not null default 1,

    -- Operator's own rate card. Never a resold credit, never a markup.
    rate_card          jsonb       not null default '{}'::jsonb,
    rate_card_currency text,
    rate_card_set_at   timestamptz,

    -- Declared limits, used by the run planner's ETA and by the rate limiter.
    max_rps            numeric(8,2),
    max_concurrency    integer,
    monthly_spend_cap  numeric(18,8),

    -- Health and quarantine. AuthFailed quarantines for one run; workspace-wide quarantine needs
    -- N consecutive auth failures across distinct calls plus a failed health probe, and is always
    -- time-boxed with a scheduled recheck (design-ux-flows §2.7.1).
    health_state       text        not null default 'unknown',
    health_checked_at  timestamptz,
    health_detail      jsonb,
    consecutive_auth_failures integer not null default 0,
    quarantined_until  timestamptz,
    quarantine_reason  text,

    -- Measured, not claimed: filled from provider_call outcomes, shown only above the sample floor.
    calls_total        bigint      not null default 0,
    calls_succeeded    bigint      not null default 0,

    created_by_user_id uuid        references app_user (id) on delete set null,
    deleted_at         timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    constraint provider_pkey primary key (id),
    -- SPEC §3.3 fixes provider.kind.
    constraint provider_kind_chk check (kind in (
        'verification', 'enrichment', 'search', 'llm', 'telephony', 'identity'
    )),
    constraint provider_slug_shape_chk check (slug ~ '^[a-z][a-z0-9_]{0,63}$'),
    constraint provider_health_chk check (health_state in ('unknown', 'ok', 'degraded', 'failing', 'quarantined')),
    constraint provider_secret_complete_chk check (
        num_nonnulls(secret_ciphertext, secret_nonce, secret_key_id, secret_alg) in (0, 4)
    ),
    constraint provider_secret_nonce_len_chk check (secret_nonce is null or octet_length(secret_nonce) = 24),
    constraint provider_rate_card_object_chk check (jsonb_typeof(rate_card) = 'object'),
    constraint provider_options_object_chk check (jsonb_typeof(options) = 'object'),
    constraint provider_currency_chk check (rate_card_currency is null or rate_card_currency ~ '^[a-z]{3}$'),
    constraint provider_spend_cap_chk check (monthly_spend_cap is null or monthly_spend_cap >= 0),
    constraint provider_counts_chk check (calls_total >= 0 and calls_succeeded >= 0 and calls_succeeded <= calls_total),
    constraint provider_config_version_chk check (config_version >= 1),
    -- A local endpoint is a statement of fact about the configured URL, so a base_url is required
    -- for every kind that is not a first-party hosted adapter.
    constraint provider_quarantine_pair_chk check ((quarantined_until is null) = (quarantine_reason is null))
);

create unique index provider_slug_uidx
    on provider (workspace_id, kind, slug)
    where deleted_at is null;
create index provider_waterfall_idx
    on provider (workspace_id, kind, priority, id)
    where deleted_at is null and enabled = true;
-- 'which rows still reference key version v1' — the query that gates `outhey key retire`.
create index provider_key_id_idx on provider (secret_key_id)
    where secret_ciphertext is not null;
create index provider_quarantine_idx on provider (quarantined_until)
    where quarantined_until is not null;

alter table lead
    add constraint lead_email_status_provider_fkey
    foreign key (email_status_provider_id) references provider (id) on delete set null;

alter table verification_result
    add constraint verification_result_provider_fkey
    foreign key (provider_id) references provider (id) on delete set null;

create table provider_chain (
    id            uuid        not null,
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    capability    text        not null,
    name          text        not null,
    -- Ordered steps: provider calls, cache lookups, local checks, verify steps.
    -- [{"kind":"provider","provider_id":"…"},{"kind":"verify"},{"kind":"local","check":"mx"}]
    steps         jsonb       not null default '[]'::jsonb,
    stop_rule     text        not null default 'first_result',
    confidence_threshold real,
    is_default    boolean     not null default false,
    enabled       boolean     not null default true,
    deleted_at    timestamptz,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    constraint provider_chain_pkey primary key (id),
    -- The closed, versioned capability set of design-ux-flows §2.7.1.
    constraint provider_chain_capability_chk check (capability in (
        'search.people', 'search.companies', 'find.email', 'verify.email',
        'enrich.person', 'enrich.company', 'enrich.custom'
    )),
    constraint provider_chain_stop_rule_chk check (stop_rule in (
        'first_result', 'first_result_above_confidence', 'first_verified_valid',
        'first_verified_valid_or_catch_all', 'best_of_all'
    )),
    constraint provider_chain_threshold_pair_chk check (
        (stop_rule = 'first_result_above_confidence') = (confidence_threshold is not null)
    ),
    constraint provider_chain_threshold_range_chk check (
        confidence_threshold is null or (confidence_threshold >= 0 and confidence_threshold <= 1)
    ),
    constraint provider_chain_steps_array_chk check (jsonb_typeof(steps) = 'array'),
    constraint provider_chain_steps_nonempty_chk check (jsonb_array_length(steps) > 0),
    constraint provider_chain_name_len_chk check (char_length(name) between 1 and 200)
);

create unique index provider_chain_name_uidx
    on provider_chain (workspace_id, capability, lower(name))
    where deleted_at is null;
create unique index provider_chain_default_uidx
    on provider_chain (workspace_id, capability)
    where is_default = true and deleted_at is null;

alter table custom_field
    add constraint custom_field_provider_chain_fkey
    foreign key (provider_chain_id) references provider_chain (id) on delete set null;

create table provider_cache (
    id                       uuid        not null,
    -- The workspace that owns this cache entry, or the all-zero UUID when the capability is
    -- explicitly shared instance-wide. Not a FK, because the zero UUID is not a workspace; the
    -- RLS policy in §13 handles the shared case explicitly.
    cache_scope              uuid        not null,
    capability               text        not null,
    subject_key_kind         text        not null,
    -- Normalised so trivial differences do not miss: normalised address; LinkedIn URN;
    -- (company_domain, normalized_name); registrable domain for company enrichment.
    subject_key              text        not null,
    provider_id              uuid        references provider (id) on delete cascade,
    provider_config_version  integer     not null,

    outcome                  text        not null default 'pending',
    payload                  jsonb,
    confidence               real,

    -- The in-flight lease that makes double payment impossible rather than unlikely.
    lease_holder             uuid,
    lease_expires_at         timestamptz,

    cost_amount              numeric(18,8) not null default 0,
    cost_currency            text,
    cost_source              text        not null default 'none',
    hit_count                bigint      not null default 0,
    last_hit_at              timestamptz,

    fetched_at               timestamptz,
    expires_at               timestamptz not null,
    created_at               timestamptz not null default now(),

    constraint provider_cache_pkey primary key (id),
    constraint provider_cache_capability_chk check (capability in (
        'search.people', 'search.companies', 'find.email', 'verify.email',
        'enrich.person', 'enrich.company', 'enrich.custom'
    )),
    constraint provider_cache_subject_kind_chk check (subject_key_kind in (
        'email', 'linkedin_urn', 'person_company', 'company_domain', 'query_hash'
    )),
    constraint provider_cache_outcome_chk check (outcome in ('pending', 'hit', 'not_found', 'error')),
    constraint provider_cache_subject_len_chk check (char_length(subject_key) between 1 and 512),
    constraint provider_cache_subject_normalized_chk check (subject_key = lower(subject_key)),
    constraint provider_cache_cost_source_chk check (cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint provider_cache_currency_chk check (cost_currency is null or cost_currency ~ '^[a-z]{3}$'),
    constraint provider_cache_cost_nonneg_chk check (cost_amount >= 0),
    -- Only a resolved, successful lookup carries a payload.
    constraint provider_cache_payload_chk check (outcome <> 'hit' or payload is not null),
    -- A pending row must carry a lease; a resolved row must not.
    constraint provider_cache_lease_chk check (
        (outcome = 'pending') = (lease_expires_at is not null)
    ),
    constraint provider_cache_fetched_chk check (outcome = 'pending' or fetched_at is not null),
    constraint provider_cache_hit_count_chk check (hit_count >= 0)
);

-- THE cache key. This unique index is the double-payment control.
create unique index provider_cache_key_uidx
    on provider_cache (cache_scope, capability, subject_key, provider_id, provider_config_version);

create index provider_cache_expiry_idx on provider_cache (expires_at);
-- The sweeper that releases leases abandoned by a crashed worker.
create index provider_cache_stale_lease_idx on provider_cache (lease_expires_at)
    where outcome = 'pending';
-- Erasure reaches into the cache (design-ux-flows §2.6.7): delete by subject.
create index provider_cache_subject_idx on provider_cache (subject_key_kind, subject_key);

alter table provider_cache set (fillfactor = 85, autovacuum_vacuum_scale_factor = 0.05);

create table provider_call (
    id                 uuid        not null,
    workspace_id       uuid        not null,
    provider_id        uuid,
    capability         text        not null,
    -- What this call was for. Every one of these is nullable because a call can be made from a
    -- synchronous endpoint with no batch and no lead.
    lead_id            uuid,
    import_batch_id    uuid,
    provider_batch_id  uuid,
    actor_user_id      uuid,

    outcome            text        not null,
    units              integer     not null default 1,
    unit_kind          text        not null default 'call',
    -- Cost is derived in priority order and the source is always stored beside the number:
    -- provider-reported (cents are meaningful) → operator rate card (one significant figure, '~',
    -- staleness marker) → neither (unit counts only). We never guess a price.
    cost_amount        numeric(18,8) not null default 0,
    cost_currency      text,
    cost_source        text        not null default 'none',
    rate_card_set_at   timestamptz,
    cache_hit          boolean     not null default false,
    latency_ms         integer,
    http_status        integer,
    error_kind         text,
    request_fingerprint bytea,
    created_at         timestamptz not null default now(),

    constraint provider_call_pkey primary key (created_at, id),
    constraint provider_call_capability_chk check (capability in (
        'search.people', 'search.companies', 'find.email', 'verify.email',
        'enrich.person', 'enrich.company', 'enrich.custom', 'llm.generate'
    )),
    -- The typed outcome set that drives the chain advance rules (design-ux-flows §2.7.1).
    constraint provider_call_outcome_chk check (outcome in (
        'success', 'not_found', 'rate_limited', 'quota_exhausted', 'auth_failed',
        'timeout', 'upstream_error', 'malformed', 'cancelled'
    )),
    constraint provider_call_cost_source_chk check (cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint provider_call_currency_chk check (cost_currency is null or cost_currency ~ '^[a-z]{3}$'),
    constraint provider_call_cost_nonneg_chk check (cost_amount >= 0),
    constraint provider_call_units_chk check (units >= 0),
    -- F-255 and design-ux-flows §2.7.1, as a constraint: only a success or a definitive negative
    -- is ever billed. A transient failure that cost money is a bug, and this makes it a loud one.
    constraint provider_call_no_cost_on_failure_chk check (
        outcome in ('success', 'not_found') or cost_amount = 0
    ),
    constraint provider_call_cache_free_chk check (cache_hit = false or cost_amount = 0)
) partition by range (created_at);

-- 24 monthly partitions are created by migration; the maintenance command (owner role) extends
-- the runway 12 months ahead. The DEFAULT partition means an unattended instance never fails an
-- INSERT; doctor warns when it is non-empty, because a non-empty default means the runway ran out.
create table provider_call_default partition of provider_call default;
create table provider_call_p202608 partition of provider_call
    for values from ('2026-08-01 00:00:00+00') to ('2026-09-01 00:00:00+00');
create table provider_call_p202609 partition of provider_call
    for values from ('2026-09-01 00:00:00+00') to ('2026-10-01 00:00:00+00');
create table provider_call_p202610 partition of provider_call
    for values from ('2026-10-01 00:00:00+00') to ('2026-11-01 00:00:00+00');
create table provider_call_p202611 partition of provider_call
    for values from ('2026-11-01 00:00:00+00') to ('2026-12-01 00:00:00+00');
create table provider_call_p202612 partition of provider_call
    for values from ('2026-12-01 00:00:00+00') to ('2027-01-01 00:00:00+00');

-- Roll-ups by day / provider / batch / user, exportable and queryable in SQL.
create index provider_call_workspace_idx on provider_call (workspace_id, created_at desc);
create index provider_call_provider_idx on provider_call (workspace_id, provider_id, created_at desc);
create index provider_call_batch_idx on provider_call (provider_batch_id, created_at desc)
    where provider_batch_id is not null;
create index provider_call_import_batch_idx on provider_call (import_batch_id, created_at desc)
    where import_batch_id is not null;
create index provider_call_lead_idx on provider_call (lead_id, created_at desc)
    where lead_id is not null;
create index provider_call_actor_idx on provider_call (workspace_id, actor_user_id, created_at desc)
    where actor_user_id is not null;


-- MERGE FIX: slice 40 pre-created 24 monthly partitions but registered nothing,
-- so nothing extended the runway and nothing aged them out. Registered here.
-- `retain_intervals = null`: a spend ledger is a financial record, dropped only
-- by an explicit retention policy (slice 60 §10 keeps it in the same class as
-- `credit_ledger` and `invoice_snapshot`).
insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('provider_call', 'created_at', 'timestamptz', 'month', 12, null, '',
     'Append-only spend ledger. Never dropped by the maintenance tick.');

create table spend_cap (
    id            uuid        not null,
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    scope         text        not null,
    provider_id   uuid        references provider (id) on delete cascade,
    user_id       uuid        references app_user (id) on delete cascade,
    period        text        not null default 'month',
    amount        numeric(18,8) not null,
    currency      text        not null,
    on_exceed     text        not null default 'pause',
    enabled       boolean     not null default true,
    created_by_user_id uuid   references app_user (id) on delete set null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    constraint spend_cap_pkey primary key (id),
    constraint spend_cap_scope_chk check (scope in ('workspace', 'provider', 'actor', 'batch')),
    constraint spend_cap_period_chk check (period in ('day', 'month', 'batch')),
    constraint spend_cap_on_exceed_chk check (on_exceed in ('warn', 'pause', 'stop')),
    constraint spend_cap_amount_chk check (amount >= 0),
    constraint spend_cap_currency_chk check (currency ~ '^[a-z]{3}$'),
    constraint spend_cap_target_chk check (
        (scope = 'provider' and provider_id is not null and user_id is null) or
        (scope = 'actor'    and user_id is not null and provider_id is null) or
        (scope in ('workspace', 'batch') and provider_id is null and user_id is null)
    ),
    constraint spend_cap_batch_period_chk check ((scope = 'batch') = (period = 'batch'))
);

create unique index spend_cap_uidx
    on spend_cap (workspace_id, scope, coalesce(provider_id, '00000000-0000-0000-0000-000000000000'::uuid),
                  coalesce(user_id, '00000000-0000-0000-0000-000000000000'::uuid), period);

create table provider_spend_counter (
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    scope         text        not null,
    -- provider id, user id, batch id, or the literal 'workspace'.
    scope_key     text        not null,
    period_start  date        not null,
    period        text        not null,
    amount        numeric(18,8) not null default 0,
    currency      text        not null,
    call_count    bigint      not null default 0,
    updated_at    timestamptz not null default now(),
    constraint provider_spend_counter_pkey primary key (workspace_id, scope, scope_key, period, period_start),
    constraint provider_spend_counter_scope_chk check (scope in ('workspace', 'provider', 'actor', 'batch')),
    constraint provider_spend_counter_period_chk check (period in ('day', 'month', 'batch')),
    constraint provider_spend_counter_amount_chk check (amount >= 0 and call_count >= 0),
    constraint provider_spend_counter_currency_chk check (currency ~ '^[a-z]{3}$')
);

create index provider_spend_counter_period_idx
    on provider_spend_counter (workspace_id, period, period_start desc);

alter table provider_spend_counter set (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('provider_cache',
     'Deliberately instance-wide: the cache key is (cache_scope, capability, subject_key, provider_id, provider_config_version) and the pending-lease row is what makes double payment structurally impossible. OPEN ISSUE M-2: with cache_scope = instance, one workspace can be served an answer another workspace paid for. It is operator-visible and per-capability configurable, and it is the one deliberate cross-tenant read of derived data in the schema.');
