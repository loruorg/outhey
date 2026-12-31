create table provider_batch (
    id                  uuid        not null,
    workspace_id        uuid        not null references workspace (id) on delete cascade,
    kind                text        not null,
    capability          text,
    provider_chain_id   uuid        references provider_chain (id) on delete set null,
    ai_prompt_version_id uuid,                                  -- FK added in §10
    target_custom_field_id uuid     references custom_field (id) on delete set null,

    -- What it runs over: a pinned selection (§3.3), a list, or an import batch.
    lead_selection_id   uuid        references lead_selection (id) on delete set null,
    lead_list_id        uuid        references lead_list (id) on delete set null,
    import_batch_id     uuid        references import_batch (id) on delete set null,
    scope_mode          text        not null default 'missing_field',

    -- The preflight, retained so the plan the operator approved is the plan that ran.
    plan                jsonb       not null default '{}'::jsonb,
    projected_calls_min bigint,
    projected_calls_max bigint,
    projected_cost_min  numeric(18,8),
    projected_cost_max  numeric(18,8),
    projected_cost_source text      not null default 'none',
    cached_units        bigint      not null default 0,
    retry_cached_misses boolean     not null default false,

    budget_cap_amount   numeric(18,8),
    budget_cap_currency text,
    on_budget_cap       text        not null default 'pause',

    state               text        not null default 'planned',
    -- Materialised on completion so the summary card survives the unit rows being dropped.
    units_total         bigint      not null default 0,
    units_ok            bigint      not null default 0,
    units_not_found     bigint      not null default 0,
    units_failed        bigint      not null default 0,
    units_skipped       bigint      not null default 0,
    units_deferred      bigint      not null default 0,
    counts_by_provider  jsonb       not null default '{}'::jsonb,
    actual_cost_amount  numeric(18,8) not null default 0,
    actual_cost_currency text,

    -- "appeared after confirmation" — rows that newly matched during execution, reported as their
    -- own line rather than silently included or silently dropped.
    appeared_after_confirmation bigint not null default 0,
    -- Retention: units are deleted after this instant; the summary above is kept forever.
    units_retained_until timestamptz,

    job_id              uuid,                                   -- cross-slice, see §14
    created_by_user_id  uuid        references app_user (id) on delete set null,
    created_at          timestamptz not null default now(),
    confirmed_at        timestamptz,
    started_at          timestamptz,
    finished_at         timestamptz,
    paused_at           timestamptz,
    pause_reason        text,
    updated_at          timestamptz not null default now(),

    constraint provider_batch_pkey primary key (id),
    constraint provider_batch_kind_chk check (kind in ('verify', 'enrich', 'find_email', 'ai_generate', 'formula')),
    constraint provider_batch_capability_chk check (capability is null or capability in (
        'search.people', 'search.companies', 'find.email', 'verify.email',
        'enrich.person', 'enrich.company', 'enrich.custom', 'llm.generate'
    )),
    constraint provider_batch_scope_mode_chk check (scope_mode in (
        'all_in_filter', 'missing_field', 'selected_rows', 'stale_or_missing'
    )),
    constraint provider_batch_state_chk check (state in (
        'planned', 'awaiting_confirmation', 'queued', 'running', 'paused',
        'completed', 'failed', 'cancelled'
    )),
    constraint provider_batch_on_cap_chk check (on_budget_cap in ('warn', 'pause', 'stop')),
    constraint provider_batch_cost_source_chk check (projected_cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint provider_batch_projection_order_chk check (
        projected_calls_min is null or projected_calls_max is null
        or projected_calls_min <= projected_calls_max
    ),
    constraint provider_batch_counts_chk check (
        units_total >= 0 and units_ok >= 0 and units_not_found >= 0 and units_failed >= 0
        and units_skipped >= 0 and units_deferred >= 0
    ),
    constraint provider_batch_ai_target_chk check (kind <> 'ai_generate' or ai_prompt_version_id is not null),
    constraint provider_batch_budget_pair_chk check (
        (budget_cap_amount is null) = (budget_cap_currency is null)
    ),
    constraint provider_batch_currency_chk check (
        (budget_cap_currency is null or budget_cap_currency ~ '^[a-z]{3}$')
        and (actual_cost_currency is null or actual_cost_currency ~ '^[a-z]{3}$')
    ),
    -- A batch never runs on an unpinned selection: the count shown is the set acted on.
    constraint provider_batch_confirmed_chk check (
        state in ('planned', 'awaiting_confirmation', 'cancelled') or confirmed_at is not null
    )
);

create index provider_batch_workspace_idx on provider_batch (workspace_id, created_at desc, id desc);
create index provider_batch_state_idx on provider_batch (workspace_id, state, created_at desc)
    where state in ('queued', 'running', 'paused');
create index provider_batch_retention_idx on provider_batch (units_retained_until)
    where units_retained_until is not null;

create table provider_batch_unit (
    id                 uuid        not null,
    workspace_id       uuid        not null,
    provider_batch_id  uuid        not null,
    lead_id            uuid        not null,
    state              text        not null default 'queued',
    attempts           smallint    not null default 0,
    -- Which provider actually answered, for per-provider attribution in the result.
    answered_by_provider_id uuid,
    provider_call_id   uuid,
    outcome_reason_code text,
    last_error         jsonb,
    cost_amount        numeric(18,8) not null default 0,
    cache_hit          boolean     not null default false,
    claimed_by         uuid,
    claimed_at         timestamptz,
    lease_expires_at   timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    -- Partition key leads the PK. Every access path is batch-scoped.
    constraint provider_batch_unit_pkey primary key (provider_batch_id, id),
    -- Idempotent by (batch, lead): resuming a batch re-runs only non-ok units and can never
    -- double-charge a lead. This uniqueness is only expressible because the partition key is
    -- provider_batch_id — the reason for hash-by-batch rather than range-by-time here.
    constraint provider_batch_unit_lead_uniq unique (provider_batch_id, lead_id),
    constraint provider_batch_unit_state_chk check (state in (
        'queued', 'claimed', 'running', 'ok', 'not_found', 'failed', 'skipped', 'deferred', 'cancelled'
    )),
    constraint provider_batch_unit_attempts_chk check (attempts >= 0 and attempts <= 100),
    constraint provider_batch_unit_cost_chk check (cost_amount >= 0),
    constraint provider_batch_unit_no_cost_on_failure_chk check (
        state in ('ok', 'not_found') or cost_amount = 0
    ),
    constraint provider_batch_unit_batch_fkey foreign key (provider_batch_id)
        references provider_batch (id) on delete cascade,
    constraint provider_batch_unit_workspace_fkey foreign key (workspace_id)
        references workspace (id) on delete cascade,
    constraint provider_batch_unit_lead_fkey foreign key (lead_id)
        references lead (id) on delete cascade,
    constraint provider_batch_unit_reason_fkey foreign key (outcome_reason_code)
        references drop_reason (code) on delete restrict
) partition by hash (provider_batch_id);

create table provider_batch_unit_p00 partition of provider_batch_unit for values with (modulus 16, remainder 0);
create table provider_batch_unit_p01 partition of provider_batch_unit for values with (modulus 16, remainder 1);
create table provider_batch_unit_p02 partition of provider_batch_unit for values with (modulus 16, remainder 2);
create table provider_batch_unit_p03 partition of provider_batch_unit for values with (modulus 16, remainder 3);
create table provider_batch_unit_p04 partition of provider_batch_unit for values with (modulus 16, remainder 4);
create table provider_batch_unit_p05 partition of provider_batch_unit for values with (modulus 16, remainder 5);
create table provider_batch_unit_p06 partition of provider_batch_unit for values with (modulus 16, remainder 6);
create table provider_batch_unit_p07 partition of provider_batch_unit for values with (modulus 16, remainder 7);
create table provider_batch_unit_p08 partition of provider_batch_unit for values with (modulus 16, remainder 8);
create table provider_batch_unit_p09 partition of provider_batch_unit for values with (modulus 16, remainder 9);
create table provider_batch_unit_p10 partition of provider_batch_unit for values with (modulus 16, remainder 10);
create table provider_batch_unit_p11 partition of provider_batch_unit for values with (modulus 16, remainder 11);
create table provider_batch_unit_p12 partition of provider_batch_unit for values with (modulus 16, remainder 12);
create table provider_batch_unit_p13 partition of provider_batch_unit for values with (modulus 16, remainder 13);
create table provider_batch_unit_p14 partition of provider_batch_unit for values with (modulus 16, remainder 14);
create table provider_batch_unit_p15 partition of provider_batch_unit for values with (modulus 16, remainder 15);

-- The claim. Partial so it stays small however much finished work the batch holds.
create index provider_batch_unit_claim_idx
    on provider_batch_unit (provider_batch_id, created_at, id)
    where state = 'queued';
-- The reaper: units whose worker died holding a lease.
create index provider_batch_unit_lease_idx
    on provider_batch_unit (lease_expires_at)
    where state in ('claimed', 'running');
-- Result drill-down: "show me the 158 not_found rows".
create index provider_batch_unit_state_idx
    on provider_batch_unit (provider_batch_id, state, id);
create index provider_batch_unit_lead_idx on provider_batch_unit (lead_id);

-- The highest-churn table in this slice: every unit is inserted once and updated two to four
-- times. fillfactor leaves room for HOT updates so those do not churn four indexes each.
-- Set on the leaves, because a partitioned parent rejects storage parameters.
alter table provider_batch_unit_p00 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p01 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p02 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p03 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p04 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p05 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p06 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p07 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p08 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p09 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p10 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p11 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p12 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p13 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p14 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
alter table provider_batch_unit_p15 set (fillfactor = 75, autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.01, autovacuum_vacuum_cost_delay = 0);
