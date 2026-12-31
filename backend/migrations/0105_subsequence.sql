-- =============================================================================
-- 0105  sub-sequences. Their steps are a `sequence_track` of kind
-- 'subsequence', so branching and sub-sequencing share one queryable structure.
-- Field note: design-api §4.10.12 calls the flag `ignore_account_daily_limits`;
-- "account" is banned by SPEC §7.13, so the column and the API field are
-- `ignore_mailbox_daily_limits` (§10, D-7).
-- =============================================================================

create table subsequence (
    id                          uuid        primary key,
    workspace_id                uuid        not null references workspace(id) on delete cascade,
    campaign_id                 uuid        not null references campaign(id) on delete cascade,
    name                        text        not null
        constraint subsequence_name_len check (char_length(name) between 1 and 120),
    name_normalised             text        not null generated always as (lower(btrim(name))) stored,
    status                      text        not null default 'draft'
        constraint subsequence_status_valid
            check (status in ('draft', 'active', 'paused', 'completed')),
    daily_limit_mode            text        not null default 'inherit'
        constraint subsequence_daily_limit_mode_valid
            check (daily_limit_mode in ('inherit', 'custom', 'none')),
    daily_limit                 int
        constraint subsequence_daily_limit_range
            check (daily_limit is null or daily_limit between 1 and 100000),
    ignore_mailbox_daily_limits boolean     not null default false,
    auto_resume_on_new_match    boolean     not null default true,
    re_entry_policy             text        not null default 'never'
        constraint subsequence_re_entry_policy_valid
            check (re_entry_policy in ('never', 'after_cooldown', 'always')),
    re_entry_cooldown_days      int
        constraint subsequence_cooldown_range
            check (re_entry_cooldown_days is null or re_entry_cooldown_days between 1 and 365),
    created_by_user_id          uuid        references app_user(id) on delete set null,
    row_version                 int         not null default 1,
    created_at                  timestamptz not null default now(),
    updated_at                  timestamptz not null default now(),
    activated_at                timestamptz,
    completed_at                timestamptz,

    constraint subsequence_unique_name unique (campaign_id, name_normalised),
    constraint subsequence_custom_limit_needs_value
        check (daily_limit_mode <> 'custom' or daily_limit is not null),
    constraint subsequence_cooldown_needs_policy
        check (re_entry_policy <> 'after_cooldown' or re_entry_cooldown_days is not null)
);

create index subsequence_campaign_idx on subsequence (campaign_id, status);
create index subsequence_ws_idx on subsequence (workspace_id, status);

create trigger subsequence_set_updated_at
    before update on subsequence
    for each row execute function tp_touch_updated_at();


-- Link the track to its subsequence (deferred from 0101 to avoid a cycle).
alter table sequence_track
    add column subsequence_id uuid references subsequence(id) on delete cascade,
    add constraint sequence_track_subsequence_kind
        check ((kind = 'subsequence') = (subsequence_id is not null));

-- One track per (version, subsequence): the subsequence's steps in that version.
create unique index sequence_track_subsequence_idx
    on sequence_track (sequence_version_id, subsequence_id)
    where subsequence_id is not null;


create table subsequence_trigger (
    id              uuid        primary key,
    workspace_id    uuid        not null references workspace(id) on delete cascade,
    subsequence_id  uuid        not null references subsequence(id) on delete cascade,
    position        smallint    not null
        constraint subsequence_trigger_position_range check (position between 1 and 50),
    kind            text        not null
        constraint subsequence_trigger_kind_valid
            check (kind in ('lead_label', 'activity', 'reply_phrase')),
    lead_label_id   uuid        references lead_label(id) on delete cascade,
    activity_event  text
        constraint subsequence_trigger_activity_valid
            check (activity_event is null or activity_event in
                   ('link_clicked', 'email_opened', 'completed_without_reply')),
    phrases         text[],
    -- 'exact' by default: `contains` makes "not interested" match a rule written
    -- for "interested" (design-api §4.10.12).
    match_mode      text        not null default 'exact'
        constraint subsequence_trigger_match_mode_valid check (match_mode in ('exact', 'contains')),
    case_sensitive  boolean     not null default false,
    enabled         boolean     not null default true,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),

    constraint subsequence_trigger_unique_position unique (subsequence_id, position),
    constraint subsequence_trigger_label_fields
        check (kind <> 'lead_label' or lead_label_id is not null),
    constraint subsequence_trigger_activity_fields
        check (kind <> 'activity' or activity_event is not null),
    constraint subsequence_trigger_phrase_fields
        check (kind <> 'reply_phrase' or (phrases is not null and cardinality(phrases) between 1 and 100))
);

-- Trigger evaluation on an inbound reply: "which subsequences watch this label?"
create index subsequence_trigger_label_idx
    on subsequence_trigger (workspace_id, lead_label_id)
    where enabled and lead_label_id is not null;
create index subsequence_trigger_kind_idx
    on subsequence_trigger (subsequence_id, kind) where enabled;

create trigger subsequence_trigger_set_updated_at
    before update on subsequence_trigger
    for each row execute function tp_touch_updated_at();
