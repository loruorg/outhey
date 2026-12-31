create table lead_label (
    id             uuid                not null,
    workspace_id   uuid                not null references workspace (id) on delete cascade,
    name           text                not null,
    -- The AI-readable definition consumed by the reply classifier. Required when ai_auto_apply
    -- is on, which is a database invariant here because a classifier with no definition is a
    -- classifier that invents one.
    description    text,
    polarity       lead_label_polarity not null,
    color          text,
    -- System labels cannot be deleted; they can be renamed and recoloured (design-api §4.11.7).
    is_system      boolean             not null default false,
    system_key     text,
    ai_auto_apply  boolean             not null default false,
    display_order  integer             not null default 100,
    lead_count     bigint              not null default 0,
    counted_at     timestamptz,
    deleted_at     timestamptz,
    created_at     timestamptz         not null default now(),
    updated_at     timestamptz         not null default now(),
    constraint lead_label_pkey primary key (id),
    constraint lead_label_name_len_chk check (char_length(name) between 1 and 100),
    constraint lead_label_description_required_chk check (
        ai_auto_apply = false or (description is not null and char_length(description) >= 10)
    ),
    constraint lead_label_system_pair_chk check ((is_system = false) = (system_key is null)),
    constraint lead_label_system_key_chk check (system_key is null or system_key in (
        'interested', 'meeting_booked', 'meeting_completed', 'won', 'lost',
        'not_interested', 'out_of_office', 'wrong_person', 'neutral'
    )),
    constraint lead_label_system_undeletable_chk check (is_system = false or deleted_at is null),
    constraint lead_label_color_chk check (color is null or color ~ '^#[0-9a-f]{6}$'),
    constraint lead_label_count_chk check (lead_count >= 0)
);

create unique index lead_label_name_uidx
    on lead_label (workspace_id, lower(name))
    where deleted_at is null;

create unique index lead_label_system_key_uidx
    on lead_label (workspace_id, system_key)
    where system_key is not null;

create index lead_label_workspace_idx on lead_label (workspace_id, display_order, id)
    where deleted_at is null;

alter table lead
    add constraint lead_label_id_fkey
    foreign key (label_id) references lead_label (id) on delete set null;

create table custom_field (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    -- The JSONB key inside lead.custom. Immutable once created: renaming it would orphan every
    -- stored value and every prompt template that references it.
    key                text        not null,
    label              text        not null,
    field_type         text        not null default 'text',
    -- The five column kinds of design-ux-flows §2.7.7.
    kind               text        not null default 'manual',
    options            jsonb       not null default '[]'::jsonb,     -- for field_type = 'select'
    default_value      text,
    -- Formula columns: a non-Turing-complete expression with a per-cell timeout and a bounded
    -- regex engine. Stored as a parsed AST, not a source string, so the evaluator never parses
    -- operator input at evaluation time.
    formula_ast        jsonb,
    formula_source     text,
    -- Provider / AI / lookup columns point at what fills them.
    provider_chain_id  uuid,                                          -- FK added in §8
    ai_prompt_id       uuid,                                          -- FK added in §10
    -- An import may never overwrite a protected field (design-ux-flows §2.6.3, "Rules").
    is_protected       boolean     not null default false,
    created_by_import_batch_id uuid,                                  -- FK added in §6
    archived_at        timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    constraint custom_field_pkey primary key (id),
    constraint custom_field_key_shape_chk check (key ~ '^[a-z][a-z0-9_]{0,63}$'),
    constraint custom_field_label_len_chk check (char_length(label) between 1 and 200),
    constraint custom_field_type_chk check (field_type in (
        'text', 'number', 'date', 'boolean', 'select', 'url', 'email'
    )),
    constraint custom_field_kind_chk check (kind in ('manual', 'provider', 'ai', 'formula', 'lookup')),
    constraint custom_field_options_chk check (jsonb_typeof(options) = 'array'),
    constraint custom_field_select_options_chk check (
        field_type <> 'select' or jsonb_array_length(options) > 0
    ),
    constraint custom_field_formula_pair_chk check (
        (kind = 'formula') = (formula_ast is not null)
    ),
    constraint custom_field_ai_pair_chk check (kind <> 'ai' or ai_prompt_id is not null)
);

-- Unique even when archived: an archived key must not be reused while values for it still sit
-- inside lead.custom, or "restore this column" would resurrect the wrong data.
create unique index custom_field_key_uidx on custom_field (workspace_id, key);
create index custom_field_workspace_idx on custom_field (workspace_id, archived_at nulls first, key);

create table custom_field_index (
    id               uuid        not null,
    workspace_id     uuid        not null references workspace (id) on delete cascade,
    custom_field_id  uuid        not null references custom_field (id) on delete cascade,
    -- The physical index name in pg_indexes, e.g. lead_custom_icp_score_num_idx.
    index_name       text        not null,
    index_kind       text        not null,
    -- The exact expression indexed, so the planner-visible expression and the query builder's
    -- expression are provably the same string.
    index_expression text        not null,
    state            text        not null default 'requested',
    requested_by_user_id uuid    references app_user (id) on delete set null,
    requested_at     timestamptz not null default now(),
    built_at         timestamptz,
    failure_reason   text,
    estimated_rows   bigint,
    index_bytes      bigint,
    constraint custom_field_index_pkey primary key (id),
    constraint custom_field_index_kind_chk check (index_kind in ('btree_numeric', 'btree_text', 'btree_date', 'btree_bool', 'trgm')),
    constraint custom_field_index_state_chk check (state in ('requested', 'building', 'ready', 'failed', 'dropped')),
    constraint custom_field_index_name_shape_chk check (index_name ~ '^[a-z][a-z0-9_]{0,62}$')
);

create unique index custom_field_index_name_uidx on custom_field_index (index_name);
create unique index custom_field_index_field_uidx
    on custom_field_index (custom_field_id, index_kind)
    where state in ('requested', 'building', 'ready');
