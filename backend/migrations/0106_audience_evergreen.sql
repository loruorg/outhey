-- =============================================================================
-- 0106  evergreen criteria and refill history
-- =============================================================================

create table campaign_audience_rule (
    campaign_id                        uuid        primary key
        references campaign(id) on delete cascade,
    workspace_id                       uuid        not null references workspace(id) on delete cascade,
    mode                               text        not null default 'snapshot'
        constraint campaign_audience_mode_valid check (mode in ('snapshot', 'rule')),
    -- The one saved-filter primitive (SPEC §7.3).
    segment_id                         uuid        references segment(id) on delete restrict,
    refill_trigger                     text        not null default 'none'
        constraint campaign_audience_refill_trigger_valid
            check (refill_trigger in ('none', 'schedule', 'low_water_mark')),
    refill_interval                    text
        constraint campaign_audience_refill_interval_valid
            check (refill_interval is null or refill_interval in ('hourly', 'daily')),
    refill_low_water_mark              int
        constraint campaign_audience_low_water_range
            check (refill_low_water_mark is null or refill_low_water_mark >= 0),
    -- Hard ceiling on new entrants so a bad import cannot enrol 90,000 overnight.
    refill_cap                         int
        constraint campaign_audience_refill_cap_range
            check (refill_cap is null or refill_cap between 1 and 1000000),
    refill_cap_period                  text        not null default 'day'
        constraint campaign_audience_refill_cap_period_valid
            check (refill_cap_period in ('day', 'week')),
    re_entry_policy                    text        not null default 'never'
        constraint campaign_audience_re_entry_valid
            check (re_entry_policy in ('never', 'after_cooldown')),
    re_entry_cooldown_days             int
        constraint campaign_audience_cooldown_range
            check (re_entry_cooldown_days is null or re_entry_cooldown_days between 1 and 3650),
    -- The whole refill holds only when the held fraction exceeds this
    -- (design-ux-flows §2.8.10) — individual held leads never block it.
    held_fraction_threshold            double precision not null default 0.25
        constraint campaign_audience_held_threshold_range
            check (held_fraction_threshold >= 0.0 and held_fraction_threshold <= 1.0),
    exclude_active_in_other_campaigns  boolean     not null default true,
    enabled                            boolean     not null default true,
    last_refill_at                     timestamptz,
    next_refill_at                     timestamptz,
    created_at                         timestamptz not null default now(),
    updated_at                         timestamptz not null default now(),

    constraint campaign_audience_rule_needs_segment
        check (mode <> 'rule' or segment_id is not null),
    constraint campaign_audience_schedule_needs_interval
        check (refill_trigger <> 'schedule' or refill_interval is not null),
    constraint campaign_audience_low_water_needs_mark
        check (refill_trigger <> 'low_water_mark' or refill_low_water_mark is not null),
    constraint campaign_audience_cooldown_needs_policy
        check (re_entry_policy <> 'after_cooldown' or re_entry_cooldown_days is not null)
);

-- The evergreen sweep is cross-workspace; workspace_id must not lead this index.
create index campaign_audience_rule_due_idx
    on campaign_audience_rule (next_refill_at)
    where enabled and refill_trigger <> 'none';

create index campaign_audience_rule_segment_idx
    on campaign_audience_rule (workspace_id, segment_id) where segment_id is not null;

create trigger campaign_audience_rule_set_updated_at
    before update on campaign_audience_rule
    for each row execute function tp_touch_updated_at();


create table campaign_refill_run (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    campaign_id        uuid        not null references campaign(id) on delete cascade,
    segment_id         uuid        references segment(id) on delete set null,
    triggered_by       text        not null
        constraint campaign_refill_triggered_by_valid
            check (triggered_by in ('schedule', 'low_water_mark', 'manual', 'api')),
    status             text        not null default 'running'
        constraint campaign_refill_status_valid
            check (status in ('running', 'succeeded', 'held', 'failed')),
    candidates_count   bigint      not null default 0,
    admitted_count     bigint      not null default 0,
    held_count         bigint      not null default 0,
    excluded_count     bigint      not null default 0,
    held_fraction      double precision
        constraint campaign_refill_held_fraction_range
            check (held_fraction is null or (held_fraction >= 0.0 and held_fraction <= 1.0)),
    cap_applied        int,
    clearance_run_id   uuid,
    -- `job.id` is bigint and lives in the WP-03 range; no FK (§9).
    job_id             uuid,
    message            text,
    started_at         timestamptz not null default now(),
    finished_at        timestamptz
);

create index campaign_refill_run_campaign_idx
    on campaign_refill_run (campaign_id, started_at desc);
create index campaign_refill_run_ws_idx
    on campaign_refill_run (workspace_id, status, started_at desc);
