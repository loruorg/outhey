-- =============================================================================
-- 0102  merge tags: fallbacks captured at insert, coverage, render check
-- =============================================================================

create table sequence_variable (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    sequence_version_id uuid        not null references sequence_version(id) on delete cascade,
    sequence_variant_id uuid        not null references sequence_variant(id) on delete cascade,
    variable_key        text        not null
        constraint sequence_variable_key_valid check (variable_key ~ '^[a-z][a-z0-9_.]{0,62}$'),
    source              text        not null
        constraint sequence_variable_source_valid
            check (source in ('builtin', 'custom_field', 'system')),
    custom_field_id     uuid        references custom_field(id) on delete restrict,
    -- Ordered chain exactly as authored: {{first_name|full_name|there}} stores
    -- {'full_name','there'} with the last element being the literal.
    fallback_chain      text[]      not null default '{}'
        constraint sequence_variable_chain_bounded check (cardinality(fallback_chain) <= 5),
    -- The resolution the operator chose on the chip (flow-campaign §6.1). Pre-flight
    -- blocks on 'none' with coverage < 1.
    resolution          text        not null default 'none'
        constraint sequence_variable_resolution_valid
            check (resolution in ('fallback_text', 'drop_sentence', 'hold_lead', 'none')),
    transform           text
        constraint sequence_variable_transform_valid
            check (transform is null or transform in ('title', 'upper', 'lower', 'trim')),
    slots               text[]      not null default '{}'
        constraint sequence_variable_slots_valid
            check (slots <@ array['subject', 'body_html', 'body_text', 'preheader']::text[]),
    occurrences         smallint    not null default 1
        constraint sequence_variable_occurrences_positive check (occurrences >= 1),
    captured_at         timestamptz not null default now(),
    captured_by_user_id uuid        references app_user(id) on delete set null,
    updated_at          timestamptz not null default now(),

    constraint sequence_variable_unique unique (sequence_variant_id, variable_key),
    constraint sequence_variable_fallback_needs_chain
        check (resolution <> 'fallback_text' or cardinality(fallback_chain) > 0),
    constraint sequence_variable_custom_field_link
        check ((source = 'custom_field') = (custom_field_id is not null))
);

-- "Which steps/variants use {{company}}?" — the coverage chip and pre-flight.
create index sequence_variable_by_key_idx
    on sequence_variable (workspace_id, variable_key);
create index sequence_variable_version_idx
    on sequence_variable (sequence_version_id, variable_key);
-- "Which sequences break if this custom field is deleted?"
create index sequence_variable_custom_field_idx
    on sequence_variable (workspace_id, custom_field_id) where custom_field_id is not null;
-- The pre-flight blocking query.
create index sequence_variable_unresolved_idx
    on sequence_variable (sequence_version_id)
    where resolution = 'none';

create trigger sequence_variable_set_updated_at
    before update on sequence_variable
    for each row execute function tp_touch_updated_at();


-- -----------------------------------------------------------------------------
-- campaign_variable_coverage — the cheap count. One row per
-- (campaign, sequence_version, variable_key), recomputed when audience_revision
-- moves. Answers "5,160 of 40,019 leads have no company" in one index lookup.
-- -----------------------------------------------------------------------------
create table campaign_variable_coverage (
    campaign_id         uuid        not null references campaign(id) on delete cascade,
    sequence_version_id uuid        not null references sequence_version(id) on delete cascade,
    variable_key        text        not null,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    audience_revision   bigint      not null,
    leads_total         bigint      not null default 0
        constraint campaign_variable_coverage_total_nonneg check (leads_total >= 0),
    leads_covered       bigint      not null default 0
        constraint campaign_variable_coverage_covered_nonneg check (leads_covered >= 0),
    leads_missing       bigint      not null default 0
        constraint campaign_variable_coverage_missing_nonneg check (leads_missing >= 0),
    coverage_rate       double precision not null default 0.0
        constraint campaign_variable_coverage_rate_range
            check (coverage_rate >= 0.0 and coverage_rate <= 1.0),
    computed_at         timestamptz not null default now(),

    primary key (campaign_id, sequence_version_id, variable_key),
    constraint campaign_variable_coverage_sums
        check (leads_covered + leads_missing = leads_total)
);

-- The pre-flight query: any variable with gaps, newest computation first.
create index campaign_variable_coverage_gaps_idx
    on campaign_variable_coverage (campaign_id, leads_missing desc)
    where leads_missing > 0;
create index campaign_variable_coverage_ws_idx
    on campaign_variable_coverage (workspace_id, variable_key);


-- -----------------------------------------------------------------------------
-- render_check_run — whole-audience lint, cached by (variant, audience_revision)
-- exactly as flow-campaign §6.4 specifies.
-- -----------------------------------------------------------------------------
create table render_check_run (
    id                        uuid        primary key,
    workspace_id              uuid        not null references workspace(id) on delete cascade,
    campaign_id               uuid        not null references campaign(id) on delete cascade,
    sequence_version_id       uuid        not null references sequence_version(id) on delete cascade,
    sequence_step_id          uuid        not null references sequence_step(id) on delete cascade,
    sequence_variant_id       uuid        not null references sequence_variant(id) on delete cascade,
    audience_revision         bigint      not null,
    status                    text        not null default 'queued'
        constraint render_check_run_status_valid
            check (status in ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    rendered_count            bigint      not null default 0,
    unresolved_variable_count bigint      not null default 0,
    fallback_used_count       bigint      not null default 0,
    artefact_count            bigint      not null default 0,
    truncated_subject_count   bigint      not null default 0,
    identical_body_count      bigint      not null default 0,
    dead_link_count           bigint      not null default 0,
    shortener_link_count      bigint      not null default 0,
    blocking_count            bigint      not null default 0,
    findings_truncated        boolean     not null default false,
    error_message             text,
    started_at                timestamptz,
    finished_at               timestamptz,
    created_at                timestamptz not null default now(),

    constraint render_check_run_cache_key unique (sequence_variant_id, audience_revision)
);

create index render_check_run_campaign_idx
    on render_check_run (campaign_id, created_at desc);
create index render_check_run_ws_idx on render_check_run (workspace_id, status);


create table render_check_finding (
    id                   uuid        primary key,
    workspace_id         uuid        not null references workspace(id) on delete cascade,
    render_check_run_id  uuid        not null references render_check_run(id) on delete cascade,
    lead_id              uuid        references lead(id) on delete cascade,
    defect_class         text        not null
        constraint render_check_finding_class_valid check (defect_class in (
            'unresolved_variable', 'fallback_used', 'artefact_double_space',
            'artefact_dangling_punctuation', 'artefact_empty_line', 'artefact_brace_survived',
            'subject_truncated', 'identical_body', 'dead_link', 'shortener_link',
            'spintax_unbalanced', 'spintax_in_url', 'header_injection_attempt', 'value_too_long')),
    severity             text        not null
        constraint render_check_finding_severity_valid
            check (severity in ('blocking', 'warning', 'info')),
    variable_key         text,
    detail               text,
    created_at           timestamptz not null default now()
);

-- The drill-down: "show me the 5,160 rows missing {{company}}".
create index render_check_finding_by_variable_idx
    on render_check_finding (render_check_run_id, variable_key)
    where variable_key is not null;
create index render_check_finding_by_class_idx
    on render_check_finding (render_check_run_id, defect_class);
create index render_check_finding_lead_idx
    on render_check_finding (workspace_id, lead_id) where lead_id is not null;
