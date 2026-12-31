create table ai_prompt (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    name               text        not null,
    -- The custom field this prompt writes into.
    output_custom_field_id uuid    references custom_field (id) on delete set null,
    -- Mandatory fallback, so a campaign can never render an empty personalization slot.
    fallback_kind      text        not null default 'exclude_lead',
    fallback_value     text,
    require_review     boolean     not null default true,
    current_version_id uuid,
    deleted_at         timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    constraint ai_prompt_pkey primary key (id),
    constraint ai_prompt_name_len_chk check (char_length(name) between 1 and 200),
    constraint ai_prompt_fallback_kind_chk check (fallback_kind in ('static', 'expression', 'exclude_lead')),
    constraint ai_prompt_fallback_value_chk check (
        (fallback_kind = 'exclude_lead') = (fallback_value is null)
    )
);

create unique index ai_prompt_name_uidx
    on ai_prompt (workspace_id, lower(name))
    where deleted_at is null;

alter table custom_field
    add constraint custom_field_ai_prompt_fkey
    foreign key (ai_prompt_id) references ai_prompt (id) on delete set null;

-- Immutable versions. Nothing in this table is ever updated after insert except retired_at;
-- an edit creates a new version, which is what makes diff, scoped rerun and free rollback work.
create table ai_prompt_version (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    ai_prompt_id       uuid        not null references ai_prompt (id) on delete cascade,
    version            integer     not null,
    template           text        not null,
    -- The model this version is pinned to. Free-text model id: we do not hardcode a model list
    -- that goes stale (design-ux-flows §2.7.8).
    provider_id        uuid        references provider (id) on delete set null,
    model_id           text        not null,
    params             jsonb       not null default '{}'::jsonb,
    -- Declared inputs, used by the run plan's input-coverage line before a single token is spent.
    input_fields       text[]      not null default '{}',
    preconditions      jsonb       not null default '[]'::jsonb,
    validators         jsonb       not null default '[]'::jsonb,
    max_output_tokens  integer,
    author_user_id     uuid        references app_user (id) on delete set null,
    created_at         timestamptz not null default now(),
    retired_at         timestamptz,
    constraint ai_prompt_version_pkey primary key (id),
    constraint ai_prompt_version_number_chk check (version >= 1),
    constraint ai_prompt_version_template_chk check (char_length(template) between 1 and 100000),
    constraint ai_prompt_version_params_chk check (jsonb_typeof(params) = 'object'),
    constraint ai_prompt_version_preconditions_chk check (jsonb_typeof(preconditions) = 'array'),
    constraint ai_prompt_version_validators_chk check (jsonb_typeof(validators) = 'array'),
    constraint ai_prompt_version_model_len_chk check (char_length(model_id) between 1 and 200)
);

create unique index ai_prompt_version_uidx on ai_prompt_version (ai_prompt_id, version);
create index ai_prompt_version_workspace_idx on ai_prompt_version (workspace_id, ai_prompt_id, version desc);

alter table ai_prompt
    add constraint ai_prompt_current_version_fkey
    foreign key (current_version_id) references ai_prompt_version (id) on delete set null;

alter table provider_batch
    add constraint provider_batch_ai_prompt_version_fkey
    foreign key (ai_prompt_version_id) references ai_prompt_version (id) on delete set null;

create table ai_generation (
    id                    uuid        not null,
    workspace_id          uuid        not null references workspace (id) on delete cascade,
    lead_id               uuid        not null references lead (id) on delete cascade,
    ai_prompt_id          uuid        not null references ai_prompt (id) on delete cascade,
    ai_prompt_version_id  uuid        not null references ai_prompt_version (id) on delete restrict,
    provider_batch_id     uuid        references provider_batch (id) on delete set null,

    status                text        not null default 'queued',
    output                text,
    -- Token cost, recorded from the model response, not estimated.
    tokens_in             integer     not null default 0,
    tokens_out            integer     not null default 0,
    cost_amount           numeric(18,8) not null default 0,
    cost_currency         text,
    cost_source           text        not null default 'none',
    model_id_returned     text,       -- what the endpoint actually answered as; catches silent routing

    validator_failures    text[]      not null default '{}',
    advisory_flags        text[]      not null default '{}',
    -- MinHash + LSH banding over 5-shingles, on a bounded sample above the row threshold.
    similarity_cluster_id uuid,
    similarity_score      real,

    review_state          text        not null default 'not_required',
    reviewed_by_user_id   uuid        references app_user (id) on delete set null,
    reviewed_at           timestamptz,
    -- A bulk approval that names what was and was not read.
    bulk_approval_id      uuid,
    edited_output         text,

    generated_at          timestamptz,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint ai_generation_pkey primary key (id),
    -- Idempotent by (prompt version, lead): a resume re-runs only non-ok units and never
    -- double-charges a cell.
    constraint ai_generation_uniq unique (ai_prompt_version_id, lead_id),
    constraint ai_generation_status_chk check (status in (
        'queued', 'running', 'ok', 'skipped_no_input', 'held_validator', 'failed', 'cancelled'
    )),
    constraint ai_generation_review_state_chk check (review_state in (
        'not_required', 'pending', 'approved', 'bulk_approved', 'edited', 'rejected'
    )),
    constraint ai_generation_tokens_chk check (tokens_in >= 0 and tokens_out >= 0),
    constraint ai_generation_cost_chk check (cost_amount >= 0),
    constraint ai_generation_cost_source_chk check (cost_source in (
        'provider_reported', 'operator_rate_card', 'none'
    )),
    constraint ai_generation_currency_chk check (cost_currency is null or cost_currency ~ '^[a-z]{3}$'),
    -- Preconditions are evaluated before the call, so a skipped row costs nothing.
    constraint ai_generation_skip_free_chk check (status <> 'skipped_no_input' or cost_amount = 0),
    constraint ai_generation_output_chk check (status <> 'ok' or output is not null)
);

-- The cell lookup: "what is the current AI value for this lead and this column".
create unique index ai_generation_cell_uidx on ai_generation (workspace_id, lead_id, ai_prompt_id);
-- The review queue: validator-flagged first, then by similarity cluster.
create index ai_generation_review_idx
    on ai_generation (workspace_id, ai_prompt_id, review_state, similarity_cluster_id, id)
    where review_state = 'pending';
-- Scoped rerun: "rerun rows generated with v1 using v3".
create index ai_generation_version_idx on ai_generation (ai_prompt_version_id, status, lead_id);
create index ai_generation_batch_idx on ai_generation (provider_batch_id)
    where provider_batch_id is not null;
-- The campaign preflight's blocking question: how many un-reviewed cells remain.
create index ai_generation_unreviewed_idx
    on ai_generation (workspace_id, ai_prompt_id)
    where review_state = 'pending' and status = 'ok';

alter table ai_generation set (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.05);

create table field_provenance (
    id                   uuid        not null,
    workspace_id         uuid        not null,
    lead_id              uuid        not null,
    -- A built-in column name ('title') or 'custom_fields.<key>'.
    field_key            text        not null,
    -- The value as of this observation. Stored, not hashed, because "Revert to" must restore it;
    -- value_hash exists for cheap change detection and for erasure verification.
    value                jsonb,
    value_hash           bytea,
    source_kind          text        not null,
    source_ref           text,
    provider_id          uuid,
    provider_batch_id    uuid,
    ai_prompt_version_id uuid,
    import_batch_id      uuid,
    actor_user_id        uuid,
    confidence           real,
    cost_amount          numeric(18,8) not null default 0,
    cost_currency        text,
    -- Retention bookkeeping: keep the current value plus 5 prior values per cell; older entries
    -- are compacted into a single 'earlier history' marker rather than kept individually.
    is_compaction_marker boolean     not null default false,
    compacted_count      integer,
    observed_at          timestamptz not null default now(),
    superseded_at        timestamptz,

    constraint field_provenance_pkey primary key (observed_at, id),
    constraint field_provenance_source_kind_chk check (source_kind in (
        'import', 'manual', 'api', 'provider', 'ai', 'formula', 'lookup', 'discovery',
        'bounce', 'automation', 'revert'
    )),
    constraint field_provenance_field_key_chk check (char_length(field_key) between 1 and 128),
    constraint field_provenance_confidence_chk check (confidence is null or (confidence >= 0 and confidence <= 1)),
    constraint field_provenance_cost_chk check (cost_amount >= 0),
    constraint field_provenance_currency_chk check (cost_currency is null or cost_currency ~ '^[a-z]{3}$'),
    constraint field_provenance_hash_len_chk check (value_hash is null or octet_length(value_hash) = 32),
    constraint field_provenance_marker_chk check (
        (is_compaction_marker = false and compacted_count is null)
        or (is_compaction_marker = true and compacted_count > 0)
    )
) partition by range (observed_at);

create table field_provenance_default partition of field_provenance default;
create table field_provenance_p202608 partition of field_provenance
    for values from ('2026-08-01 00:00:00+00') to ('2026-09-01 00:00:00+00');
create table field_provenance_p202609 partition of field_provenance
    for values from ('2026-09-01 00:00:00+00') to ('2026-10-01 00:00:00+00');
create table field_provenance_p202610 partition of field_provenance
    for values from ('2026-10-01 00:00:00+00') to ('2026-11-01 00:00:00+00');
create table field_provenance_p202611 partition of field_provenance
    for values from ('2026-11-01 00:00:00+00') to ('2026-12-01 00:00:00+00');
create table field_provenance_p202612 partition of field_provenance
    for values from ('2026-12-01 00:00:00+00') to ('2027-01-01 00:00:00+00');

-- ⌘I on a cell: current value, source, timestamp, confidence, cost, and prior values with
-- "Revert to". One index answers all of it.
create index field_provenance_cell_idx
    on field_provenance (lead_id, field_key, observed_at desc);
-- Erasure and per-workspace retention sweeps.
create index field_provenance_workspace_idx on field_provenance (workspace_id, observed_at desc);
-- "Which cells did prompt version v1 write" — the input to a scoped rerun and a rollback.
create index field_provenance_prompt_version_idx
    on field_provenance (ai_prompt_version_id, observed_at desc)
    where ai_prompt_version_id is not null;
create index field_provenance_import_batch_idx
    on field_provenance (import_batch_id, observed_at desc)
    where import_batch_id is not null;
-- The current value of a cell is the one not yet superseded.
create index field_provenance_current_idx
    on field_provenance (lead_id, field_key)
    where superseded_at is null;

-- Leaves again; the maintenance command applies the same parameters to each new monthly partition.
alter table field_provenance_default  set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table field_provenance_p202608 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table field_provenance_p202609 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table field_provenance_p202610 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table field_provenance_p202611 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);
alter table field_provenance_p202612 set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.02);


-- MERGE FIX: registered for the same reason as `provider_call`. 24 months is
-- slice 40 §15.2's stated horizon for provenance.
insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('field_provenance', 'observed_at', 'timestamptz', 'month', 12, 24, '',
     'Would otherwise be the largest table in the product; monthly drops are the '
     'only bounded way to age it (slice 40 §15.2).');
