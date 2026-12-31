-- =============================================================================
-- 0101  sequence versions, tracks, steps, branch conditions, variants
-- =============================================================================

create table sequence_version (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    campaign_id        uuid        not null references campaign(id) on delete cascade,
    version_no         int         not null
        constraint sequence_version_no_positive check (version_no >= 1),
    status             text        not null default 'draft'
        constraint sequence_version_status_valid
            check (status in ('draft', 'published', 'superseded')),
    -- sha256 of the canonical serialisation of tracks+steps+variants+variables.
    -- This is the hash clearance binds to.
    content_hash       bytea
        constraint sequence_version_hash_len
            check (content_hash is null or octet_length(content_hash) = 32),
    parent_version_id  uuid        references sequence_version(id) on delete set null,
    notes              text,
    created_by_user_id uuid        references app_user(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),
    published_at       timestamptz,
    superseded_at      timestamptz,

    constraint sequence_version_unique_no unique (campaign_id, version_no),
    constraint sequence_version_published_has_hash
        check (status = 'draft' or (content_hash is not null and published_at is not null))
);

-- Exactly one open draft per campaign.
create unique index sequence_version_one_draft_idx
    on sequence_version (campaign_id)
    where status = 'draft';

create index sequence_version_ws_campaign_idx
    on sequence_version (workspace_id, campaign_id, version_no desc);

create trigger sequence_version_set_updated_at
    before update on sequence_version
    for each row execute function tp_touch_updated_at();

-- Deferred pointers from 0100.
alter table campaign
    add constraint campaign_draft_version_fk
        foreign key (draft_sequence_version_id) references sequence_version(id) on delete set null,
    add constraint campaign_live_version_fk
        foreign key (live_sequence_version_id) references sequence_version(id) on delete set null;

create index campaign_live_version_idx
    on campaign (live_sequence_version_id) where live_sequence_version_id is not null;


-- -----------------------------------------------------------------------------
-- sequence_track — the one representation for the main spine, conditional
-- branches and sub-sequences (§2.4). `subsequence_id` is added in 0105.
-- -----------------------------------------------------------------------------
create table sequence_track (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    sequence_version_id uuid        not null references sequence_version(id) on delete cascade,
    kind                text        not null
        constraint sequence_track_kind_valid check (kind in ('main', 'branch', 'subsequence')),
    name                text        not null
        constraint sequence_track_name_len check (char_length(name) between 1 and 80),
    parent_track_id     uuid        references sequence_track(id) on delete cascade,
    depth               smallint    not null default 0
        constraint sequence_track_depth_range check (depth between 0 and 3),
    position            smallint    not null default 1
        constraint sequence_track_position_range check (position between 1 and 500),
    -- What happens to a lead that reaches the end of this track.
    on_complete         text        not null default 'rejoin_main'
        constraint sequence_track_on_complete_valid
            check (on_complete in ('rejoin_main', 'terminate')),
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),

    constraint sequence_track_unique_name unique (sequence_version_id, name),
    -- Only a conditional track hangs off another track. `main` and
    -- `subsequence` are both roots: a sub-sequence is a separate list attached
    -- to the campaign, not a nested branch.
    constraint sequence_track_branch_has_parent
        check ((kind = 'branch') = (parent_track_id is not null)),
    constraint sequence_track_depth_matches_kind
        check ((kind = 'branch' and depth between 1 and 3)
            or (kind <> 'branch' and depth = 0)),
    -- Only a conditional track can rejoin the spine it forked from.
    constraint sequence_track_rejoin_only_branch
        check (kind = 'branch' or on_complete = 'terminate')
);

create unique index sequence_track_one_main_idx
    on sequence_track (sequence_version_id)
    where kind = 'main';

create index sequence_track_version_idx
    on sequence_track (sequence_version_id, kind, position);

create index sequence_track_parent_idx
    on sequence_track (parent_track_id) where parent_track_id is not null;

create trigger sequence_track_set_updated_at
    before update on sequence_track
    for each row execute function tp_touch_updated_at();


-- -----------------------------------------------------------------------------
-- sequence_step
-- `email` and `manual_task` are the two shipping kinds (SPEC §3.2, WP-08).
-- `branch` is required by the adopted `track` concept (SPEC §7.2); `wait`,
-- `update`, `webhook`, `goal` and `exit` are authored in the same list and are
-- validated here so the grammar cannot drift into a jsonb blob later.
-- The parity term "task" is spelled `manual_task` throughout (SPEC §3.2).
-- -----------------------------------------------------------------------------
create table sequence_step (
    id                     uuid        primary key,
    workspace_id           uuid        not null references workspace(id) on delete cascade,
    sequence_version_id    uuid        not null references sequence_version(id) on delete cascade,
    track_id               uuid        not null references sequence_track(id) on delete cascade,
    position               smallint    not null
        constraint sequence_step_position_range check (position between 1 and 200),
    kind                   text        not null default 'email'
        constraint sequence_step_kind_valid check (kind in (
            'email', 'manual_task', 'branch', 'wait', 'update', 'webhook', 'goal', 'exit')),
    enabled                boolean     not null default true,

    -- Delay on the edge INTO this step. Additive (design-api §4.10.10).
    delay_days             int         not null default 0
        constraint sequence_step_delay_days_range check (delay_days between 0 and 365),
    delay_hours            int         not null default 0
        constraint sequence_step_delay_hours_range check (delay_hours between 0 and 23),
    delay_minutes          int         not null default 0
        constraint sequence_step_delay_minutes_range check (delay_minutes between 0 and 59),
    -- flow-campaign §5.6: `sending days` is the default and honest unit.
    delay_day_basis        text        not null default 'sending_days'
        constraint sequence_step_delay_basis_valid
            check (delay_day_basis in ('sending_days', 'calendar_days')),

    -- email --------------------------------------------------------------------
    -- Follow-ups thread under an earlier step when same_thread_followups is on.
    thread_under_step_id   uuid        references sequence_step(id) on delete set null,

    -- manual_task --------------------------------------------------------------
    task_title             text,
    task_instructions      text,
    task_channel           text
        constraint sequence_step_task_channel_valid
            check (task_channel is null or task_channel in ('call', 'linkedin', 'sms', 'other')),
    task_due_in_days       int
        constraint sequence_step_task_due_range check (task_due_in_days is null or task_due_in_days between 0 and 90),
    task_assignee_strategy text
        constraint sequence_step_task_assignee_valid
            check (task_assignee_strategy is null or task_assignee_strategy in
                   ('campaign_owner', 'lead_owner', 'round_robin')),
    task_timeout_days      int         not null default 3
        constraint sequence_step_task_timeout_range check (task_timeout_days between 1 and 90),

    -- branch -------------------------------------------------------------------
    branch_combinator      text
        constraint sequence_step_branch_combinator_valid
            check (branch_combinator is null or branch_combinator in ('all', 'any')),
    branch_true_track_id   uuid        references sequence_track(id) on delete restrict,
    branch_on_unmatched    text        not null default 'continue'
        constraint sequence_step_branch_unmatched_valid
            check (branch_on_unmatched in ('continue', 'exit')),

    -- goal / exit --------------------------------------------------------------
    goal_lead_label_id     uuid        references lead_label(id) on delete set null,
    goal_exits_lead        boolean     not null default true,
    exit_reason            text,

    -- webhook ------------------------------------------------------------------
    webhook_url            text,
    -- Envelope-encrypted signing secret: ciphertext + nonce + key version.
    webhook_secret_ciphertext bytea,
    webhook_secret_nonce      bytea
        constraint sequence_step_webhook_nonce_len
            check (webhook_secret_nonce is null or octet_length(webhook_secret_nonce) = 24),
    webhook_secret_key_id     text,

    row_version            int         not null default 1,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),

    -- Reorder happens inside one transaction, so the position constraint defers.
    constraint sequence_step_unique_position unique (track_id, position)
        deferrable initially deferred,

    constraint sequence_step_task_fields
        check (kind <> 'manual_task' or (task_title is not null and task_channel is not null)),
    constraint sequence_step_branch_fields
        check (kind <> 'branch' or (branch_true_track_id is not null and branch_combinator is not null)),
    constraint sequence_step_webhook_fields
        check (kind <> 'webhook' or webhook_url is not null),
    constraint sequence_step_webhook_secret_complete
        check (num_nonnulls(webhook_secret_ciphertext, webhook_secret_nonce, webhook_secret_key_id) in (0, 3)),
    constraint sequence_step_goal_fields
        check (kind <> 'goal' or goal_lead_label_id is not null),
    constraint sequence_step_thread_target
        check (thread_under_step_id is null or kind = 'email'),
    constraint sequence_step_delay_nonzero_unit
        check (kind <> 'wait' or delay_days + delay_hours + delay_minutes > 0)
);

create index sequence_step_version_idx
    on sequence_step (sequence_version_id, track_id, position);

create index sequence_step_ws_idx on sequence_step (workspace_id, sequence_version_id);

-- The sequence map draws these edges.
create index sequence_step_branch_target_idx
    on sequence_step (branch_true_track_id) where branch_true_track_id is not null;

-- "Which campaigns still have an enabled email step?" and the planner's step lookup.
create index sequence_step_email_idx
    on sequence_step (sequence_version_id, position)
    where kind = 'email' and enabled;

create trigger sequence_step_set_updated_at
    before update on sequence_step
    for each row execute function tp_touch_updated_at();


-- Actions performed by an `update` step. Rows, so "which campaigns write custom
-- field X" is an index scan.
create table sequence_step_action (
    id               uuid        primary key,
    workspace_id     uuid        not null references workspace(id) on delete cascade,
    sequence_step_id uuid        not null references sequence_step(id) on delete cascade,
    position         smallint    not null
        constraint sequence_step_action_position_range check (position between 1 and 50),
    action           text        not null
        constraint sequence_step_action_valid check (action in (
            'set_lead_label', 'add_tag', 'remove_tag', 'set_custom_field',
            'move_pipeline_stage', 'set_lead_owner')),
    lead_label_id    uuid        references lead_label(id) on delete cascade,
    custom_field_id  uuid        references custom_field(id) on delete cascade,
    tag              text,
    field_value      text,
    -- No FK: `pipeline_stage` is created by WP-12 in the 0140 range, after this
    -- migration. See §9 (cross-slice references).
    pipeline_stage_id uuid,
    owner_user_id    uuid        references app_user(id) on delete set null,
    created_at       timestamptz not null default now(),

    constraint sequence_step_action_unique_position unique (sequence_step_id, position),
    constraint sequence_step_action_label_fields
        check (action <> 'set_lead_label' or lead_label_id is not null),
    constraint sequence_step_action_tag_fields
        check (action not in ('add_tag', 'remove_tag') or tag is not null),
    constraint sequence_step_action_field_fields
        check (action <> 'set_custom_field' or custom_field_id is not null),
    constraint sequence_step_action_stage_fields
        check (action <> 'move_pipeline_stage' or pipeline_stage_id is not null)
);

create index sequence_step_action_step_idx
    on sequence_step_action (sequence_step_id, position);
create index sequence_step_action_custom_field_idx
    on sequence_step_action (workspace_id, custom_field_id) where custom_field_id is not null;


-- -----------------------------------------------------------------------------
-- sequence_branch_condition — the condition builder, one row per predicate.
-- One level of nesting: rows in the same `group_no` combine with
-- `group_combinator`; groups combine with sequence_step.branch_combinator.
-- -----------------------------------------------------------------------------
create table sequence_branch_condition (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    sequence_step_id   uuid        not null references sequence_step(id) on delete cascade,
    group_no           smallint    not null default 1
        constraint sequence_branch_group_range check (group_no between 1 and 20),
    group_combinator   text        not null default 'all'
        constraint sequence_branch_group_combinator_valid
            check (group_combinator in ('all', 'any')),
    position           smallint    not null
        constraint sequence_branch_position_range check (position between 1 and 50),
    predicate          text        not null
        constraint sequence_branch_predicate_valid check (predicate in (
            'replied', 'reply_classified', 'reply_contains', 'bounced', 'send_failed',
            'auto_reply_received', 'opened', 'clicked', 'lead_field', 'on_lead_list',
            'has_tag', 'in_campaign', 'days_elapsed', 'date_passed')),
    operator           text        not null default 'is'
        constraint sequence_branch_operator_valid check (operator in (
            'is', 'is_not', 'contains', 'not_contains', 'gt', 'gte', 'lt', 'lte',
            'is_empty', 'is_not_empty', 'in', 'not_in')),
    negate             boolean     not null default false,

    lead_label_id      uuid        references lead_label(id) on delete cascade,
    custom_field_id    uuid        references custom_field(id) on delete cascade,
    field_key          text,
    lead_list_id       uuid        references lead_list(id) on delete cascade,
    other_campaign_id  uuid        references campaign(id) on delete cascade,
    tag                text,

    value_text         text,
    value_number       numeric,
    value_date         date,
    value_list         text[],
    match_mode         text        not null default 'exact'
        constraint sequence_branch_match_mode_valid check (match_mode in ('exact', 'contains')),
    case_sensitive     boolean     not null default false,
    bounce_class       text
        constraint sequence_branch_bounce_class_valid
            check (bounce_class is null or bounce_class in
                   ('hard', 'soft', 'policy', 'reputation', 'content', 'unknown')),
    days               int
        constraint sequence_branch_days_range check (days is null or days between 0 and 365),
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    constraint sequence_branch_unique_position unique (sequence_step_id, group_no, position),
    constraint sequence_branch_label_fields
        check (predicate <> 'reply_classified' or lead_label_id is not null),
    constraint sequence_branch_phrase_fields
        check (predicate <> 'reply_contains' or (value_list is not null and cardinality(value_list) > 0)),
    constraint sequence_branch_field_fields
        check (predicate <> 'lead_field' or (custom_field_id is not null or field_key is not null)),
    constraint sequence_branch_list_fields
        check (predicate <> 'on_lead_list' or lead_list_id is not null),
    constraint sequence_branch_campaign_fields
        check (predicate <> 'in_campaign' or other_campaign_id is not null),
    constraint sequence_branch_tag_fields
        check (predicate <> 'has_tag' or tag is not null),
    constraint sequence_branch_elapsed_fields
        check (predicate <> 'days_elapsed' or days is not null),
    constraint sequence_branch_date_fields
        check (predicate <> 'date_passed' or value_date is not null)
);

create index sequence_branch_condition_step_idx
    on sequence_branch_condition (sequence_step_id, group_no, position);
create index sequence_branch_condition_label_idx
    on sequence_branch_condition (workspace_id, lead_label_id) where lead_label_id is not null;
create index sequence_branch_condition_field_idx
    on sequence_branch_condition (workspace_id, custom_field_id) where custom_field_id is not null;

create trigger sequence_branch_condition_set_updated_at
    before update on sequence_branch_condition
    for each row execute function tp_touch_updated_at();


-- -----------------------------------------------------------------------------
-- sequence_variant — A..Z. The 26-variant ceiling is structural: the label
-- domain is a single upper-case letter and (step, label) is unique.
-- -----------------------------------------------------------------------------
create table sequence_variant (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    sequence_step_id   uuid        not null references sequence_step(id) on delete cascade,
    label              text        not null
        constraint sequence_variant_label_valid check (label ~ '^[A-Z]$'),
    subject            text
        constraint sequence_variant_subject_len check (subject is null or char_length(subject) <= 2000),
    -- CR/LF can never reach a header slot; stripped at render, rejected here too.
    constraint sequence_variant_subject_single_line
        check (subject is null or subject !~ '[\r\n]'),
    body_html          text
        constraint sequence_variant_body_html_size check (body_html is null or octet_length(body_html) <= 524288),
    body_text          text
        constraint sequence_variant_body_text_size check (body_text is null or octet_length(body_text) <= 524288),
    preheader          text
        constraint sequence_variant_preheader_len check (preheader is null or char_length(preheader) <= 150),
    enabled            boolean     not null default true,
    weight             smallint    not null default 50
        constraint sequence_variant_weight_range check (weight between 0 and 100),
    content_hash       bytea
        constraint sequence_variant_hash_len
            check (content_hash is null or octet_length(content_hash) = 32),
    -- Cohort marker: results before this instant are not comparable (§7.1 of the flow).
    entered_at         timestamptz not null default now(),
    paused_at          timestamptz,
    paused_by_promotion boolean    not null default false,
    created_by_user_id uuid        references app_user(id) on delete set null,
    row_version        int         not null default 1,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    constraint sequence_variant_unique_label unique (sequence_step_id, label),
    constraint sequence_variant_has_body
        check (body_html is not null or body_text is not null)
);

create index sequence_variant_step_idx
    on sequence_variant (sequence_step_id, label);
create index sequence_variant_enabled_idx
    on sequence_variant (sequence_step_id) where enabled;
create index sequence_variant_ws_idx on sequence_variant (workspace_id, sequence_step_id);

create trigger sequence_variant_set_updated_at
    before update on sequence_variant
    for each row execute function tp_touch_updated_at();


-- ≤5 attachments per variant, enforced structurally by the position domain.
create table sequence_variant_attachment (
    sequence_variant_id uuid        not null references sequence_variant(id) on delete cascade,
    -- No FK: the `file` table's owning slice is undetermined. See §9.
    file_id             uuid        not null,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    position            smallint    not null
        constraint sequence_variant_attachment_position_range check (position between 1 and 5),
    filename            text        not null,
    byte_size           bigint      not null
        constraint sequence_variant_attachment_size check (byte_size > 0 and byte_size <= 26214400),
    content_type        text        not null,
    created_at          timestamptz not null default now(),

    primary key (sequence_variant_id, file_id),
    constraint sequence_variant_attachment_unique_position unique (sequence_variant_id, position)
);

create index sequence_variant_attachment_file_idx
    on sequence_variant_attachment (workspace_id, file_id);
