create table lead_list (
    id                uuid        not null,
    workspace_id      uuid        not null references workspace (id) on delete cascade,
    name              text        not null,
    description       text,
    tags              text[]      not null default '{}',
    -- Cached statistics for GET /lead_lists/{id}/stats. Exact below the honesty threshold,
    -- estimated above it, and the row says which (design-ux-flows §2.6.1).
    lead_count        bigint      not null default 0,
    count_is_estimate boolean     not null default false,
    counts_by_status  jsonb       not null default '{}'::jsonb,
    counted_at        timestamptz,
    created_by_user_id uuid       references app_user (id) on delete set null,
    deleted_at        timestamptz,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    constraint lead_list_pkey primary key (id),
    constraint lead_list_name_len_chk check (char_length(name) between 1 and 200),
    constraint lead_list_count_chk check (lead_count >= 0),
    constraint lead_list_counts_object_chk check (jsonb_typeof(counts_by_status) = 'object')
);

create unique index lead_list_name_uidx
    on lead_list (workspace_id, lower(name))
    where deleted_at is null;

create index lead_list_workspace_idx
    on lead_list (workspace_id, created_at desc, id desc)
    where deleted_at is null;

create table lead_list_member (
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    lead_list_id           uuid        not null references lead_list (id) on delete cascade,
    lead_id                uuid        not null references lead (id) on delete cascade,
    added_at               timestamptz not null default now(),
    added_by_user_id       uuid        references app_user (id) on delete set null,
    added_by_import_batch_id uuid,                                  -- FK added in §6
    -- 'move' and 'copy' both land here; the origin is kept so an accidental move is reversible.
    added_via              text        not null default 'manual',
    moved_from_lead_list_id uuid       references lead_list (id) on delete set null,
    constraint lead_list_member_pkey primary key (lead_list_id, lead_id),
    constraint lead_list_member_added_via_chk check (added_via in (
        'manual', 'import', 'api', 'move', 'copy', 'discovery', 'segment_subscription', 'automation'
    ))
);

-- "Which lists is this lead on" — the lead detail drawer, and the maintenance path that keeps
-- lead.list_ids in step.
create index lead_list_member_lead_idx on lead_list_member (lead_id, lead_list_id);
create index lead_list_member_batch_idx on lead_list_member (added_by_import_batch_id)
    where added_by_import_batch_id is not null;
create index lead_list_member_workspace_idx on lead_list_member (workspace_id, lead_list_id, added_at desc);

create table segment (
    id                 uuid        not null,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    name               text        not null,
    description        text,
    entity             text        not null default 'lead',
    -- The filter tree of design-api §4.11.4. Depth ≤ 4 and ≤ 50 conditions are enforced in the
    -- application, where the error can name the offending node; the CHECK below is the backstop
    -- that keeps a hand-written INSERT from storing something unparseable.
    filter             jsonb       not null,
    visibility         text        not null default 'workspace',
    -- Cached count, refreshed on a schedule. Honest about its own precision.
    cached_count       bigint,
    count_is_estimate  boolean     not null default false,
    count_source       text,
    counted_at         timestamptz,
    -- Trailing average of cached_count, used by the subscription hold rule (§3.2).
    count_trailing_avg double precision,
    created_by_user_id uuid        references app_user (id) on delete set null,
    deleted_at         timestamptz,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    constraint segment_pkey primary key (id),
    constraint segment_name_len_chk check (char_length(name) between 1 and 200),
    constraint segment_entity_chk check (entity in ('lead', 'deal')),
    constraint segment_visibility_chk check (visibility in ('private', 'workspace')),
    constraint segment_filter_object_chk check (jsonb_typeof(filter) = 'object'),
    constraint segment_filter_size_chk check (pg_column_size(filter) <= 65536),
    constraint segment_count_source_chk check (count_source is null or count_source in ('exact', 'planner_estimate', 'hll')),
    constraint segment_cached_count_chk check (cached_count is null or cached_count >= 0)
);

create unique index segment_name_uidx
    on segment (workspace_id, entity, lower(name))
    where deleted_at is null;

create index segment_workspace_idx
    on segment (workspace_id, entity, updated_at desc, id desc)
    where deleted_at is null;

-- The refresh scheduler claims due segments with SELECT … FOR UPDATE SKIP LOCKED.
create index segment_recount_due_idx
    on segment (counted_at nulls first)
    where deleted_at is null;

create table segment_subscription (
    id                     uuid        not null,
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    segment_id             uuid        not null references segment (id) on delete cascade,
    -- Cross-slice: campaign is owned by the campaigns slice. See §14.
    campaign_id            uuid        not null,
    enabled                boolean     not null default false,
    max_new_leads_per_day  integer,
    max_leads_per_refill   integer,
    -- Hold and notify when the segment count jumps by more than this multiple of its
    -- trailing average.
    hold_growth_multiple   numeric(6,2) not null default 3.00,
    held_at                timestamptz,
    held_reason            text,
    last_refill_at         timestamptz,
    last_refill_count      integer     not null default 0,
    leads_added_total      bigint      not null default 0,
    created_by_user_id     uuid        references app_user (id) on delete set null,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),
    constraint segment_subscription_pkey primary key (id),
    -- A subscription cannot be enabled until both ceilings are set.
    constraint segment_subscription_ceiling_chk check (
        enabled = false or (max_new_leads_per_day is not null and max_leads_per_refill is not null)
    ),
    constraint segment_subscription_daily_chk check (max_new_leads_per_day is null or max_new_leads_per_day > 0),
    constraint segment_subscription_refill_chk check (max_leads_per_refill is null or max_leads_per_refill > 0),
    constraint segment_subscription_growth_chk check (hold_growth_multiple >= 1),
    constraint segment_subscription_counts_chk check (last_refill_count >= 0 and leads_added_total >= 0)
);

create unique index segment_subscription_uidx on segment_subscription (campaign_id, segment_id);
create index segment_subscription_due_idx
    on segment_subscription (workspace_id, last_refill_at nulls first)
    where enabled = true and held_at is null;

create table lead_selection (
    id                    uuid        not null,
    workspace_id          uuid        not null references workspace (id) on delete cascade,
    filter                jsonb       not null,
    -- Composable exclusions: rows the operator unticked after selecting all.
    excluded_lead_ids     uuid[]      not null default '{}',
    included_lead_ids     uuid[]      not null default '{}',
    mode                  text        not null,
    -- The pin. The job acts on rows at or below this boundary, so it acts on exactly what was
    -- counted; rows that newly match during execution are reported separately.
    pinned_max_created_at timestamptz,
    pinned_max_id         uuid,
    -- Any destructive, paid or send-affecting action forces an exact count, computed as the
    -- first step of the job and shown in the confirmation.
    exact_count           bigint,
    estimated_count       bigint,
    counted_at            timestamptz,
    created_by_user_id    uuid        references app_user (id) on delete set null,
    created_at            timestamptz not null default now(),
    expires_at            timestamptz not null,
    constraint lead_selection_pkey primary key (id),
    constraint lead_selection_mode_chk check (mode in ('explicit_ids', 'filter_all', 'filter_all_except')),
    constraint lead_selection_filter_object_chk check (jsonb_typeof(filter) = 'object'),
    constraint lead_selection_counts_chk check (
        (exact_count is null or exact_count >= 0) and (estimated_count is null or estimated_count >= 0)
    ),
    constraint lead_selection_pin_pair_chk check (
        (pinned_max_created_at is null) = (pinned_max_id is null)
    )
);

create index lead_selection_expiry_idx on lead_selection (expires_at);
create index lead_selection_workspace_idx on lead_selection (workspace_id, created_at desc);
