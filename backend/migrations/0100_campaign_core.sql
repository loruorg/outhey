-- =============================================================================
-- 0100  campaign core: lifecycle, sending policy, mailbox assignment, events
-- Depends on: workspace, app_user (0001-0059), mailbox, tracking_domain (0080-0089)
-- =============================================================================

-- SPEC §3.3 fixes this value set. It is the only native enum in slice 30.
create type campaign_status as enum ('draft', 'active', 'paused', 'completed', 'blocked');

-- Shared touch trigger. CREATE OR REPLACE so that a sibling slice defining the
-- identical function is a no-op rather than a conflict.
create or replace function tp_touch_updated_at() returns trigger
language plpgsql as $$
begin
    new.updated_at := now();
    return new;
end;
$$;

create table campaign (
    id                          uuid            primary key,
    workspace_id                uuid            not null
        references workspace(id) on delete cascade,
    name                        text            not null
        constraint campaign_name_len check (char_length(name) between 1 and 120),
    -- Case-insensitive uniqueness per workspace (design-api §4.10.4).
    name_normalised             text            not null
        generated always as (lower(btrim(name))) stored,

    status                      campaign_status not null default 'draft',
    -- Free-form code, not a message. Required when the system blocks the campaign.
    status_reason               text,
    -- Cached diagnosis (SPEC §3.3 keeps `status` to five values; flow-campaign §11.1
    -- needs eleven display states). Never read for authorization or send eligibility.
    activity_state              text            not null default 'not_started'
        constraint campaign_activity_state_valid check (activity_state in (
            'not_started', 'ready', 'scheduled', 'sending', 'throttled',
            'idle', 'winding_down', 'stopped', 'finished')),
    activity_state_at           timestamptz     not null default now(),

    owner_user_id               uuid            references app_user(id) on delete set null,
    created_by_user_id          uuid            references app_user(id) on delete set null,

    -- Start / end (flow-campaign §8.1).
    start_mode                  text            not null default 'manual'
        constraint campaign_start_mode_valid check (start_mode in ('manual', 'at_time', 'on_clearance')),
    starts_at                   timestamptz,
    end_mode                    text            not null default 'none'
        constraint campaign_end_mode_valid check (end_mode in ('none', 'on_date', 'after_sends')),
    ends_at                     timestamptz,
    end_after_sends             bigint
        constraint campaign_end_after_sends_positive check (end_after_sends is null or end_after_sends > 0),

    -- Mailbox selection (design-api §4.10.4).
    selection_mode              text            not null default 'explicit'
        constraint campaign_selection_mode_valid check (selection_mode in ('explicit', 'tag', 'all_healthy')),
    mailbox_tag_filter          text[]          not null default '{}',

    -- Pointers filled in by 0101 / 0107 (constraints added there).
    draft_sequence_version_id   uuid,
    live_sequence_version_id    uuid,
    active_clearance_run_id     uuid,

    -- Bumped by any audience mutation (lead add/remove, refill, enrichment write).
    -- Deliberately NOT part of the clearance key (design-ux-flows §2.8.9).
    audience_revision           bigint          not null default 1,

    -- Pause / stop semantics (flow-campaign §11.2).
    paused_at                   timestamptz,
    pause_mode                  text
        constraint campaign_pause_mode_valid check (pause_mode is null or pause_mode in ('all', 'new_leads_only')),
    pause_reason                text,
    resume_policy               text            not null default 'shift'
        constraint campaign_resume_policy_valid check (resume_policy in ('shift', 'catchup')),
    resume_catchup_days         int             not null default 3
        constraint campaign_resume_catchup_days_range check (resume_catchup_days between 1 and 30),
    stop_requested_at           timestamptz,
    stop_finish_in_flight       boolean         not null default true,

    activated_at                timestamptz,
    first_launched_at           timestamptz,
    completed_at                timestamptz,
    archived_at                 timestamptz,
    deleted_at                  timestamptz,

    row_version                 int             not null default 1,
    created_at                  timestamptz     not null default now(),
    updated_at                  timestamptz     not null default now(),

    constraint campaign_blocked_needs_reason
        check (status <> 'blocked' or status_reason is not null),
    constraint campaign_end_after_start
        check (ends_at is null or starts_at is null or ends_at > starts_at),
    constraint campaign_end_mode_fields
        check ((end_mode = 'on_date') = (ends_at is not null)
           and (end_mode = 'after_sends') = (end_after_sends is not null)),
    constraint campaign_start_mode_fields
        check (start_mode <> 'at_time' or starts_at is not null),
    constraint campaign_tag_selection_needs_filter
        check (selection_mode <> 'tag' or cardinality(mailbox_tag_filter) > 0),
    constraint campaign_mailbox_tag_filter_bounded
        check (cardinality(mailbox_tag_filter) <= 50)
);

create unique index campaign_name_uniq
    on campaign (workspace_id, name_normalised)
    where deleted_at is null;

-- The campaigns index: default view, newest first, archived and deleted hidden.
create index campaign_ws_recent_idx
    on campaign (workspace_id, updated_at desc)
    where deleted_at is null and archived_at is null;

create index campaign_ws_status_idx
    on campaign (workspace_id, status, created_at desc)
    where deleted_at is null;

create index campaign_ws_owner_idx
    on campaign (workspace_id, owner_user_id)
    where deleted_at is null;

-- The scheduler sweep is cross-workspace and must not start with workspace_id.
create index campaign_active_sweep_idx
    on campaign (id)
    where status = 'active' and deleted_at is null;

-- "Which campaigns are due to start?" — small, partial, cheap to re-scan every minute.
create index campaign_pending_start_idx
    on campaign (starts_at)
    where status = 'active' and starts_at is not null and activated_at is null and deleted_at is null;

create trigger campaign_set_updated_at
    before update on campaign
    for each row execute function tp_touch_updated_at();


-- -----------------------------------------------------------------------------
-- campaign_policy — 1:1 with campaign. Column names are identical to the JSON
-- field names in design-api §4.10.5 (SPEC §3.1). Kept out of `campaign` so the
-- campaign row stays narrow for index scans and so a policy edit bumps one
-- revision counter that clearance can bind to.
-- -----------------------------------------------------------------------------
create table campaign_policy (
    campaign_id                        uuid    primary key
        references campaign(id) on delete cascade,
    workspace_id                       uuid    not null
        references workspace(id) on delete cascade,
    revision                           int     not null default 1,
    -- sha256 of the canonical serialisation of this row, computed in Rust.
    policy_hash                        bytea
        constraint campaign_policy_hash_len check (policy_hash is null or octet_length(policy_hash) = 32),

    -- Volume ------------------------------------------------------------------
    daily_limit                        int
        constraint campaign_policy_daily_limit_range
            check (daily_limit is null or daily_limit between 1 and 100000),
    max_new_leads_per_day              int
        constraint campaign_policy_max_new_leads_range
            check (max_new_leads_per_day is null or max_new_leads_per_day between 1 and 100000),
    per_domain_daily_limit             int
        constraint campaign_policy_per_domain_limit_range
            check (per_domain_daily_limit is null or per_domain_daily_limit between 1 and 100000),
    limit_per_company_per_day          int
        constraint campaign_policy_company_limit_range
            check (limit_per_company_per_day is null or limit_per_company_per_day between 1 and 100),
    prioritize_new_leads               boolean not null default false,
    slow_ramp_enabled                  boolean not null default true,
    slow_ramp_start                    int     not null default 2
        constraint campaign_policy_ramp_start_range check (slow_ramp_start between 1 and 1000),
    slow_ramp_step                     int     not null default 2
        constraint campaign_policy_ramp_step_range check (slow_ramp_step between 1 and 1000),

    -- Pacing ------------------------------------------------------------------
    time_gap_minutes                   int     not null default 9
        constraint campaign_policy_time_gap_range check (time_gap_minutes between 0 and 1440),
    random_extra_minutes_max           int     not null default 5
        constraint campaign_policy_jitter_range check (random_extra_minutes_max between 0 and 120),
    mailbox_min_gap_seconds            int     not null default 60
        constraint campaign_policy_mailbox_min_gap_range check (mailbox_min_gap_seconds between 0 and 86400),
    mailbox_max_gap_seconds            int     not null default 360
        constraint campaign_policy_mailbox_max_gap_range check (mailbox_max_gap_seconds between 0 and 86400),

    -- Stopping ----------------------------------------------------------------
    stop_on_reply                      boolean not null default true,
    stop_on_auto_reply                 boolean not null default false,
    stop_on_click                      boolean not null default false,
    stop_on_open                       boolean not null default false,
    stop_company_on_reply              boolean not null default false,
    stop_on_goal_reached               boolean not null default true,
    ooo_defer_days                     int     not null default 1
        constraint campaign_policy_ooo_defer_range check (ooo_defer_days between 0 and 30),

    -- Tracking ----------------------------------------------------------------
    open_tracking                      boolean not null default false,
    link_tracking                      boolean not null default false,
    tracking_domain_id                 uuid    references tracking_domain(id) on delete set null,

    -- Delivery ----------------------------------------------------------------
    delivery_optimization              text    not null default 'text_only_first'
        constraint campaign_policy_delivery_opt_valid
            check (delivery_optimization in ('off', 'text_only', 'text_only_first')),
    same_thread_followups              boolean not null default true,
    provider_matching                  boolean not null default false,
    provider_matching_wait_minutes     int     not null default 240
        constraint campaign_policy_provider_wait_range check (provider_matching_wait_minutes between 0 and 1440),
    allow_risky_emails                 boolean not null default false,
    bounce_shield                      boolean not null default true,
    sticky_mailbox                     boolean not null default true,

    -- Compliance --------------------------------------------------------------
    insert_unsubscribe_header          boolean not null default true,
    insert_unsubscribe_link            boolean not null default true,
    sender_identification_block        boolean not null default true,

    -- Routing -----------------------------------------------------------------
    cc                                 text[]  not null default '{}'
        constraint campaign_policy_cc_bounded check (cardinality(cc) <= 5),
    bcc                                text[]  not null default '{}'
        constraint campaign_policy_bcc_bounded check (cardinality(bcc) <= 5),
    reply_to_override                  text,

    -- Timezone ----------------------------------------------------------------
    per_lead_timezone                  boolean not null default false,
    timezone_mode                      text    not null default 'campaign'
        constraint campaign_policy_timezone_mode_valid
            check (timezone_mode in ('lead', 'campaign', 'mailbox')),
    fallback_tz                        text    not null default 'UTC',

    -- Variant testing (verdict maths lives in WP-08 only, SPEC §7.5) -----------
    auto_optimize_variants             boolean not null default false,
    auto_optimize_metric               text    not null default 'reply_rate'
        constraint campaign_policy_optimize_metric_valid
            check (auto_optimize_metric in ('reply_rate', 'positive_reply_rate', 'click_rate', 'open_rate')),
    auto_optimize_min_sends_per_variant int    not null default 200
        constraint campaign_policy_optimize_min_sends_range
            check (auto_optimize_min_sends_per_variant between 1 and 1000000),
    auto_optimize_min_events           int     not null default 25
        constraint campaign_policy_optimize_min_events_range
            check (auto_optimize_min_events between 1 and 1000000),
    auto_optimize_min_p_best           double precision not null default 0.95
        constraint campaign_policy_optimize_p_best_range
            check (auto_optimize_min_p_best > 0.5 and auto_optimize_min_p_best < 1.0),
    auto_optimize_min_days             int     not null default 7
        constraint campaign_policy_optimize_min_days_range check (auto_optimize_min_days between 1 and 90),
    auto_optimize_holdout_rate         double precision not null default 0.10
        constraint campaign_policy_holdout_range
            check (auto_optimize_holdout_rate >= 0.0 and auto_optimize_holdout_rate <= 0.5),
    variant_assignment_mode            text    not null default 'consistent_letter'
        constraint campaign_policy_variant_mode_valid
            check (variant_assignment_mode in ('consistent_letter', 'independent_per_step')),
    variant_daily_balancing            boolean not null default true,
    variant_assignment_salt            text    not null,

    -- Safety ------------------------------------------------------------------
    -- Thresholds, hysteresis and cooldown live in protection_rule (WP-09, SPEC §7.6).
    -- This is the on/off participation flag only; it is not a second engine.
    protection_enabled                 boolean not null default true,
    hyper_mode                         boolean not null default false,
    hyper_mode_acknowledged_by_user_id uuid    references app_user(id) on delete set null,
    hyper_mode_acknowledged_at         timestamptz,

    updated_by_user_id                 uuid    references app_user(id) on delete set null,
    created_at                         timestamptz not null default now(),
    updated_at                         timestamptz not null default now(),

    constraint campaign_policy_gap_order
        check (mailbox_min_gap_seconds <= mailbox_max_gap_seconds),
    constraint campaign_policy_tracking_needs_domain
        check ((open_tracking is false and link_tracking is false) or tracking_domain_id is not null),
    constraint campaign_policy_hyper_mode_acknowledged
        check (hyper_mode is false or hyper_mode_acknowledged_at is not null),
    constraint campaign_policy_salt_len
        check (char_length(variant_assignment_salt) between 16 and 128)
);

create index campaign_policy_ws_idx on campaign_policy (workspace_id);
create index campaign_policy_tracking_domain_idx
    on campaign_policy (tracking_domain_id) where tracking_domain_id is not null;

create trigger campaign_policy_set_updated_at
    before update on campaign_policy
    for each row execute function tp_touch_updated_at();


-- ESP routing rules as ordered rows, not jsonb: they are evaluated in order by the
-- rotation code and audited per rule.
create table campaign_esp_routing_rule (
    id           uuid        primary key,
    workspace_id uuid        not null references workspace(id) on delete cascade,
    campaign_id  uuid        not null references campaign(id) on delete cascade,
    position     smallint    not null
        constraint campaign_esp_rule_position_range check (position between 1 and 100),
    from_esp     text        not null
        constraint campaign_esp_rule_from_valid
            check (from_esp in ('google', 'microsoft', 'zoho', 'smtp', 'other', 'any')),
    to_esp       text        not null
        constraint campaign_esp_rule_to_valid
            check (to_esp in ('google', 'microsoft', 'zoho', 'smtp', 'other', 'any')),
    action       text        not null
        constraint campaign_esp_rule_action_valid check (action in ('allow', 'deny')),
    created_at   timestamptz not null default now(),

    constraint campaign_esp_rule_unique_position unique (campaign_id, position)
);

create index campaign_esp_routing_rule_campaign_idx
    on campaign_esp_routing_rule (workspace_id, campaign_id, position);


-- Free-form grouping label (SPEC §3.2 `tag`). Stored normalised; no FK, because
-- the workspace tag vocabulary is implicit.
create table campaign_tag (
    workspace_id uuid        not null references workspace(id) on delete cascade,
    campaign_id  uuid        not null references campaign(id) on delete cascade,
    tag          text        not null
        constraint campaign_tag_len check (char_length(tag) between 1 and 60),
    created_at   timestamptz not null default now(),

    primary key (campaign_id, tag)
);

create index campaign_tag_lookup_idx on campaign_tag (workspace_id, tag);


-- Campaign-to-mailbox assignment.
create table campaign_mailbox (
    campaign_id      uuid        not null references campaign(id) on delete cascade,
    mailbox_id       uuid        not null references mailbox(id) on delete cascade,
    workspace_id     uuid        not null references workspace(id) on delete cascade,
    added_by         text        not null default 'explicit'
        constraint campaign_mailbox_added_by_valid
            check (added_by in ('explicit', 'tag', 'all_healthy')),
    enabled          boolean     not null default true,
    weight           smallint    not null default 100
        constraint campaign_mailbox_weight_range check (weight between 0 and 1000),
    -- Cached eligibility (flow-campaign §8.3). The authoritative evaluation is the
    -- clearance run; this is what the picker greys out with a reason.
    eligible         boolean     not null default false,
    ineligible_reason text
        constraint campaign_mailbox_ineligible_reason_valid
            check (ineligible_reason is null or ineligible_reason in (
                'not_connected', 'auth_failing', 'paused', 'spf_failing', 'dkim_failing',
                'dmarc_missing', 'reply_ingestion_failing', 'warmup_not_started',
                'daily_limit_reached', 'protection_paused', 'removed_by_operator')),
    last_eligible_at timestamptz,
    excluded_at      timestamptz,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),

    primary key (campaign_id, mailbox_id),
    -- A mailbox removed from the campaign always names why (the picker greys it
    -- with the reason rather than hiding it).
    constraint campaign_mailbox_excluded_needs_reason
        check (excluded_at is null or ineligible_reason is not null)
);

-- "Which campaigns use this mailbox?" — the mailbox detail screen and the
-- rotation planner both ask it.
create index campaign_mailbox_by_mailbox_idx
    on campaign_mailbox (workspace_id, mailbox_id)
    where enabled;

-- The rotation candidate set for one campaign.
create index campaign_mailbox_eligible_idx
    on campaign_mailbox (campaign_id)
    where enabled and eligible;

create trigger campaign_mailbox_set_updated_at
    before update on campaign_mailbox
    for each row execute function tp_touch_updated_at();


-- -----------------------------------------------------------------------------
-- campaign_event — append-only campaign timeline (flow-campaign §13). Grants in
-- 0109 give the app role SELECT/INSERT only; there is no UPDATE path.
-- `detail` is jsonb because it is an audit payload that is read whole and never
-- filtered on in a hot query — the one place in this slice where that is true.
-- -----------------------------------------------------------------------------
create table campaign_event (
    id                uuid        primary key,
    workspace_id      uuid        not null references workspace(id) on delete cascade,
    campaign_id       uuid        not null references campaign(id) on delete cascade,
    kind              text        not null
        constraint campaign_event_kind_valid check (kind in (
            'created', 'launched', 'paused', 'resumed', 'stopped', 'completed',
            'blocked', 'unblocked', 'cleared', 'clearance_invalidated',
            'option_changed', 'sequence_published', 'schedule_changed',
            'mailbox_set_changed', 'audience_changed', 'refilled',
            'variant_promoted', 'variant_promotion_reverted',
            'archived', 'unarchived', 'duplicated')),
    actor_kind        text        not null default 'system'
        constraint campaign_event_actor_kind_valid
            check (actor_kind in ('user', 'api_key', 'system')),
    actor_user_id     uuid        references app_user(id) on delete set null,
    -- Set when the change increased risk and the operator ticked the in-row
    -- acknowledgement (flow-campaign §8.2).
    risk_acknowledged boolean     not null default false,
    summary           text,
    detail            jsonb       not null default '{}'::jsonb,
    created_at        timestamptz not null default now()
);

create index campaign_event_timeline_idx
    on campaign_event (campaign_id, created_at desc);

create index campaign_event_ws_kind_idx
    on campaign_event (workspace_id, kind, created_at desc);
