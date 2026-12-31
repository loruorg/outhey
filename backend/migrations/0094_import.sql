create table import_template (
    id             uuid        not null,
    workspace_id   uuid        not null references workspace (id) on delete cascade,
    name           text        not null,
    -- {"csv column": "lead field or custom_fields.key"} plus per-column transforms.
    mapping        jsonb       not null default '{}'::jsonb,
    transforms     jsonb       not null default '[]'::jsonb,
    rules          jsonb       not null default '{}'::jsonb,
    created_by_user_id uuid    references app_user (id) on delete set null,
    deleted_at     timestamptz,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    constraint import_template_pkey primary key (id),
    constraint import_template_name_len_chk check (char_length(name) between 1 and 200),
    constraint import_template_mapping_chk check (jsonb_typeof(mapping) = 'object'),
    constraint import_template_transforms_chk check (jsonb_typeof(transforms) = 'array'),
    constraint import_template_rules_chk check (jsonb_typeof(rules) = 'object')
);

create unique index import_template_name_uidx
    on import_template (workspace_id, lower(name))
    where deleted_at is null;

-- Recurring ingestion. Every re-fetchable source kind carries the same schedule control
-- (design-ux-flows §2.7.12); a dropped file is inherently one-shot and says so.
create table import_source (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    name               text        not null,
    source_kind        text        not null,
    -- URL, sheet id + range, connector id, or SQL text. Secrets are never stored here; they are
    -- referenced by integration id and resolved at run time.
    source_config      jsonb       not null default '{}'::jsonb,
    import_template_id uuid        references import_template (id) on delete set null,
    schedule           text        not null default 'manual',
    -- A scheduled run whose reconciliation crosses this drop rate holds and notifies instead of
    -- importing silently.
    hold_drop_rate     numeric(4,3) not null default 0.200,
    enabled            boolean     not null default true,
    last_run_at        timestamptz,
    next_run_at        timestamptz,
    last_import_batch_id uuid,
    created_by_user_id uuid        references app_user (id) on delete set null,
    deleted_at         timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    constraint import_source_pkey primary key (id),
    constraint import_source_kind_chk check (source_kind in (
        'file', 'url', 'google_sheets', 'hubspot', 'pipedrive', 'sql', 'api', 'webhook'
    )),
    constraint import_source_schedule_chk check (schedule in ('manual', 'hourly', 'daily', 'weekly')),
    -- A one-shot file upload cannot carry a schedule.
    constraint import_source_file_manual_chk check (source_kind <> 'file' or schedule = 'manual'),
    constraint import_source_hold_rate_chk check (hold_drop_rate >= 0 and hold_drop_rate <= 1),
    constraint import_source_config_chk check (jsonb_typeof(source_config) = 'object')
);

create unique index import_source_name_uidx
    on import_source (workspace_id, lower(name))
    where deleted_at is null;
create index import_source_due_idx
    on import_source (next_run_at)
    where enabled = true and deleted_at is null and schedule <> 'manual';

create table import_batch (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    import_source_id   uuid        references import_source (id) on delete set null,
    import_template_id uuid        references import_template (id) on delete set null,
    -- Re-import lineage: batch v2 links to v1 so "411 rows recovered from batch #118" is a join,
    -- not a guess, and nothing double-counts.
    parent_import_batch_id uuid    references import_batch (id) on delete set null,
    sequence_number    bigint      not null,        -- human-facing "#118", per workspace

    source_kind        text        not null,
    source_ref         text,
    file_name          text,
    file_bytes         bigint,
    file_sha256        bytea,
    -- Every detection is an editable control that shows what was detected, so every detection
    -- is stored, including the override the operator applied.
    detected_encoding  text,
    detected_delimiter text,
    detected_quote_char text,
    header_row_count   smallint    not null default 1,
    detection_overridden boolean   not null default false,

    mapping            jsonb       not null default '{}'::jsonb,
    transforms         jsonb       not null default '[]'::jsonb,
    rules              jsonb       not null default '{}'::jsonb,
    dedupe_mode        text        not null default 'skip',
    dedupe_scope       text        not null default 'workspace',
    lawful_basis       text        not null default 'unknown',

    target_lead_list_id uuid       references lead_list (id) on delete set null,
    target_campaign_id  uuid,                                   -- cross-slice, see §14

    state              text        not null default 'staging',
    -- The balance sheet totals. Detail per bucket lives in import_reconciliation_line; these are
    -- the four numbers that must add up, kept as columns so the batch list renders without a
    -- rollup query over millions of ledger rows.
    rows_in_file       bigint      not null default 0,
    rows_parsed        bigint      not null default 0,
    rows_unparseable   bigint      not null default 0,
    rows_created       bigint      not null default 0,
    rows_updated       bigint      not null default 0,
    rows_dropped       bigint      not null default 0,
    rows_recovered_from_parent bigint not null default 0,
    -- Above the honesty threshold the reconciliation is a sampled estimate and says so.
    counts_are_estimate boolean    not null default false,
    scanned_rows       bigint      not null default 0,
    sampled_rows       bigint,

    -- Projected provider spend shown before the write, and what was actually spent.
    projected_cost_amount numeric(18,8),
    projected_cost_currency text,
    projected_cost_source text,
    actual_cost_amount numeric(18,8) not null default 0,

    custom_fields_created text[]   not null default '{}',
    -- Retention: raw payloads are kept indefinitely for rejected/unresolved rows and only for a
    -- configurable window for successfully imported rows (design-ux-flows §2.6.5).
    raw_retention_days smallint    not null default 30,
    staging_bytes      bigint      not null default 0,
    revertible_until   timestamptz,
    reverted_at        timestamptz,
    reverted_by_user_id uuid       references app_user (id) on delete set null,

    -- Cross-slice: the queue row that executes the batch. See §14.
    job_id             uuid,
    created_by_user_id uuid        references app_user (id) on delete set null,
    created_at         timestamptz not null default now(),
    reconciled_at      timestamptz,
    confirmed_at       timestamptz,
    confirmed_by_user_id uuid      references app_user (id) on delete set null,
    applied_at         timestamptz,
    failed_at          timestamptz,
    failure_reason     text,
    updated_at         timestamptz not null default now(),

    constraint import_batch_pkey primary key (id),
    constraint import_batch_state_chk check (state in (
        'staging',          -- file streaming into import_row; nothing written to lead
        'reconciling',      -- computing the balance sheet
        'awaiting_review',  -- the balance sheet is on screen; still nothing written to lead
        'applying',         -- the only state that writes to lead
        'applied',
        'held',             -- a scheduled run crossed its drop-rate threshold
        'failed',
        'cancelled',
        'reverted'
    )),
    constraint import_batch_source_kind_chk check (source_kind in (
        'file', 'url', 'google_sheets', 'hubspot', 'pipedrive', 'sql', 'api', 'webhook', 'discovery'
    )),
    constraint import_batch_dedupe_mode_chk check (dedupe_mode in (
        'skip', 'fill_empty', 'overwrite_mapped', 'allow_duplicate'
    )),
    constraint import_batch_dedupe_scope_chk check (dedupe_scope in (
        'list', 'campaign', 'workspace', 'workspace_and_active_campaigns'
    )),
    constraint import_batch_lawful_basis_chk check (lawful_basis in (
        'express', 'implied_business_relationship', 'implied_publication',
        'legitimate_interest', 'unknown'
    )),
    constraint import_batch_cost_source_chk check (projected_cost_source is null or projected_cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint import_batch_currency_chk check (
        projected_cost_currency is null or projected_cost_currency ~ '^[a-z]{3}$'
    ),
    constraint import_batch_counts_nonneg_chk check (
        rows_in_file >= 0 and rows_parsed >= 0 and rows_unparseable >= 0 and rows_created >= 0
        and rows_updated >= 0 and rows_dropped >= 0 and scanned_rows >= 0
    ),
    -- The balance sheet must balance, in the database, whenever the counts are exact.
    constraint import_batch_parse_balance_chk check (
        counts_are_estimate = true or state in ('staging', 'reconciling')
        or rows_parsed + rows_unparseable = rows_in_file
    ),
    constraint import_batch_apply_balance_chk check (
        counts_are_estimate = true or state <> 'applied'
        or rows_created + rows_updated + rows_dropped = rows_parsed
    ),
    -- Nothing is written to lead before the reconciliation was computed and confirmed.
    constraint import_batch_gate_chk check (
        state not in ('applying', 'applied') or (reconciled_at is not null and confirmed_at is not null)
    ),
    constraint import_batch_retention_chk check (raw_retention_days between 0 and 3650),
    constraint import_batch_no_self_parent_chk check (parent_import_batch_id is null or parent_import_batch_id <> id)
);

create unique index import_batch_sequence_uidx on import_batch (workspace_id, sequence_number);
create index import_batch_workspace_idx on import_batch (workspace_id, created_at desc, id desc);
create index import_batch_state_idx on import_batch (workspace_id, state, created_at desc)
    where state in ('staging', 'reconciling', 'awaiting_review', 'applying', 'held');
create index import_batch_parent_idx on import_batch (parent_import_batch_id)
    where parent_import_batch_id is not null;
-- The retention sweeper: which batches have raw payloads that may now be dropped.
create index import_batch_retention_idx on import_batch (applied_at)
    where state = 'applied';

alter table lead
    add constraint lead_created_by_import_batch_fkey
    foreign key (created_by_import_batch_id) references import_batch (id) on delete set null;

alter table lead_list_member
    add constraint lead_list_member_import_batch_fkey
    foreign key (added_by_import_batch_id) references import_batch (id) on delete set null;

alter table custom_field
    add constraint custom_field_import_batch_fkey
    foreign key (created_by_import_batch_id) references import_batch (id) on delete set null;

alter table import_source
    add constraint import_source_last_batch_fkey
    foreign key (last_import_batch_id) references import_batch (id) on delete set null;

create table import_row (
    id               uuid        not null,
    workspace_id     uuid        not null,
    import_batch_id  uuid        not null,
    row_number       bigint      not null,          -- 1-based line number in the source
    -- The source row exactly as read, keys in source column order. Never normalised, never
    -- trimmed: this is the byte-for-byte copy the rejects CSV is generated from.
    raw              jsonb,
    -- The row after mapping and transforms. Null while the row is still unparsed.
    mapped           jsonb,
    outcome          text        not null default 'pending',
    reason_code      text        references drop_reason (code) on delete restrict,
    reason_detail    text,
    suggested_fix    text,
    -- The lead this row created, updated or collided with. Present on every outcome that has
    -- one, which is what makes each bucket in the balance sheet clickable.
    lead_id          uuid,
    existing_lead_id uuid,
    -- Repair: applying a fix re-runs only these rows into the same batch.
    repaired_at      timestamptz,
    repair_of_row_id uuid,
    -- Restore: an operator flipping a policy bucket back on re-runs exactly these rows.
    restored_at      timestamptz,
    resolved_at      timestamptz,
    created_at       timestamptz not null default now(),

    -- Partition key must be in the primary key. batch_id leads it so every access path
    -- (ledger paging, rejects export, retention delete) prunes to one partition set.
    constraint import_row_pkey primary key (import_batch_id, id),
    constraint import_row_outcome_chk check (outcome in (
        'pending', 'created', 'updated', 'dropped', 'deferred', 'repaired'
    )),
    -- A drop is never anonymous. This is the binding rule, as a constraint.
    constraint import_row_reason_required_chk check (
        (outcome = 'dropped') = (reason_code is not null)
    ),
    constraint import_row_raw_object_chk check (raw is null or jsonb_typeof(raw) = 'object'),
    constraint import_row_mapped_object_chk check (mapped is null or jsonb_typeof(mapped) = 'object'),
    constraint import_row_row_number_chk check (row_number >= 1),
    constraint import_row_batch_fkey foreign key (import_batch_id)
        references import_batch (id) on delete cascade,
    constraint import_row_workspace_fkey foreign key (workspace_id)
        references workspace (id) on delete cascade,
    constraint import_row_lead_fkey foreign key (lead_id)
        references lead (id) on delete set null,
    constraint import_row_existing_lead_fkey foreign key (existing_lead_id)
        references lead (id) on delete set null
) partition by hash (import_batch_id);

create table import_row_p00 partition of import_row for values with (modulus 16, remainder 0);
create table import_row_p01 partition of import_row for values with (modulus 16, remainder 1);
create table import_row_p02 partition of import_row for values with (modulus 16, remainder 2);
create table import_row_p03 partition of import_row for values with (modulus 16, remainder 3);
create table import_row_p04 partition of import_row for values with (modulus 16, remainder 4);
create table import_row_p05 partition of import_row for values with (modulus 16, remainder 5);
create table import_row_p06 partition of import_row for values with (modulus 16, remainder 6);
create table import_row_p07 partition of import_row for values with (modulus 16, remainder 7);
create table import_row_p08 partition of import_row for values with (modulus 16, remainder 8);
create table import_row_p09 partition of import_row for values with (modulus 16, remainder 9);
create table import_row_p10 partition of import_row for values with (modulus 16, remainder 10);
create table import_row_p11 partition of import_row for values with (modulus 16, remainder 11);
create table import_row_p12 partition of import_row for values with (modulus 16, remainder 12);
create table import_row_p13 partition of import_row for values with (modulus 16, remainder 13);
create table import_row_p14 partition of import_row for values with (modulus 16, remainder 14);
create table import_row_p15 partition of import_row for values with (modulus 16, remainder 15);

-- Row order inside a batch, for the ledger viewer and for repair idempotency.
create unique index import_row_number_uidx on import_row (import_batch_id, row_number);
-- "Show me the 41 rows in the SUPPRESSED_BLOCKLIST bucket" — the clickable drop.
create index import_row_bucket_idx on import_row (import_batch_id, reason_code, row_number)
    where reason_code is not null;
create index import_row_outcome_idx on import_row (import_batch_id, outcome, row_number);
create index import_row_lead_idx on import_row (lead_id) where lead_id is not null;
-- Erasure must reach into staging (design-ux-flows §2.6.7).
create index import_row_workspace_idx on import_row (workspace_id, created_at);

-- Storage parameters cannot be set on a partitioned parent; Postgres requires them on the leaves.
alter table import_row_p00 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p01 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p02 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p03 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p04 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p05 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p06 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p07 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p08 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p09 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p10 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p11 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p12 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p13 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p14 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table import_row_p15 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);

create table import_reconciliation_line (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    import_batch_id    uuid        not null references import_batch (id) on delete cascade,
    -- 'projected' is computed before the write; 'resolved' is recomputed after it; 'delta' is
    -- the post-verification difference, which is how a verification loss that lands after the
    -- write still shows up as a named, attributable drop.
    phase              text        not null default 'projected',
    section            text        not null,
    reason_code        text        references drop_reason (code) on delete restrict,
    label              text        not null,
    row_count          bigint      not null default 0,
    -- Policy buckets are flippable inline; the flip is stored so the balance sheet the operator
    -- confirmed is the one that was executed.
    is_policy_choice   boolean     not null default false,
    is_included        boolean     not null default false,
    included_changed_by_user_id uuid references app_user (id) on delete set null,
    -- Honesty about precision, per line, not per screen.
    count_is_estimate  boolean     not null default false,
    scanned_rows       bigint,
    denominator_rows   bigint,
    -- Projected provider spend attributable to this line.
    cost_amount        numeric(18,8),
    cost_currency      text,
    cost_source        text,
    cached_units       bigint,
    billable_units     bigint,
    display_order      integer     not null default 100,
    computed_at        timestamptz not null default now(),
    constraint import_reconciliation_line_pkey primary key (id),
    constraint import_reconciliation_line_phase_chk check (phase in ('projected', 'resolved', 'delta')),
    constraint import_reconciliation_line_section_chk check (section in (
        'rows_in_file', 'candidates', 'created', 'updated', 'dropped', 'will_import',
        'verification', 'spend'
    )),
    constraint import_reconciliation_line_count_chk check (row_count >= 0),
    constraint import_reconciliation_line_cost_source_chk check (
        cost_source is null or cost_source in ('provider_reported', 'operator_rate_card', 'none')
    ),
    constraint import_reconciliation_line_currency_chk check (
        cost_currency is null or cost_currency ~ '^[a-z]{3}$'
    ),
    -- Every line in the 'dropped' section names its reason. No anonymous shrinkage.
    constraint import_reconciliation_line_reason_chk check (
        section <> 'dropped' or reason_code is not null
    )
);

create unique index import_reconciliation_line_uidx
    on import_reconciliation_line (import_batch_id, phase, section, coalesce(reason_code, ''));
create index import_reconciliation_line_batch_idx
    on import_reconciliation_line (import_batch_id, phase, display_order);
