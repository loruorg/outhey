-- =============================================================================
-- 0104  schedules, reusable presets, holiday calendars
-- Column note: `schedule_tz` follows SPEC §3.1 (`_tz` = IANA zone). design-api
-- §4.10.9 calls the JSON field `timezone`; the API field is renamed to
-- `schedule_tz` so column and field agree (§10, D-6).
-- =============================================================================

create table schedule_preset (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    name               text        not null
        constraint schedule_preset_name_len check (char_length(name) between 1 and 60),
    name_normalised    text        not null generated always as (lower(btrim(name))) stored,
    description        text,
    schedule_tz        text        not null,
    is_workspace_default boolean   not null default false,
    created_by_user_id uuid        references app_user(id) on delete set null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    constraint schedule_preset_unique_name unique (workspace_id, name_normalised)
);

create unique index schedule_preset_default_idx
    on schedule_preset (workspace_id) where is_workspace_default;

create trigger schedule_preset_set_updated_at
    before update on schedule_preset
    for each row execute function tp_touch_updated_at();


create table schedule_preset_window (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    schedule_preset_id uuid        not null references schedule_preset(id) on delete cascade,
    position           smallint    not null
        constraint schedule_preset_window_position_range check (position between 1 and 20),
    -- ISO-8601 weekdays, Monday = 1.
    days               smallint[]  not null
        constraint schedule_preset_window_days_valid
            check (cardinality(days) between 1 and 7
                   and days <@ array[1, 2, 3, 4, 5, 6, 7]::smallint[]),
    from_time          time        not null,
    to_time            time        not null,
    created_at         timestamptz not null default now(),

    constraint schedule_preset_window_unique_position unique (schedule_preset_id, position),
    -- A window crossing midnight is expressed as two windows (design-api §4.10.9).
    constraint schedule_preset_window_ordered check (from_time < to_time)
);

create index schedule_preset_window_preset_idx
    on schedule_preset_window (schedule_preset_id, position);


create table campaign_schedule (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    campaign_id        uuid        not null references campaign(id) on delete cascade,
    name               text
        constraint campaign_schedule_name_len check (name is null or char_length(name) <= 60),
    days               smallint[]  not null
        constraint campaign_schedule_days_valid
            check (cardinality(days) between 1 and 7
                   and days <@ array[1, 2, 3, 4, 5, 6, 7]::smallint[]),
    from_time          time        not null,
    to_time            time        not null,
    schedule_tz        text        not null,
    priority           int         not null default 100,
    -- research-deliverability §5: the one DST behaviour we implement.
    dst_policy         text        not null default 'shift_forward_once'
        constraint campaign_schedule_dst_policy_valid
            check (dst_policy in ('shift_forward_once')),
    enabled            boolean     not null default true,
    source_preset_id   uuid        references schedule_preset(id) on delete set null,
    row_version        int         not null default 1,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    constraint campaign_schedule_ordered check (from_time < to_time)
);

-- The scheduler asks "which windows apply to this campaign right now".
create index campaign_schedule_campaign_idx
    on campaign_schedule (campaign_id, priority)
    where enabled;
create index campaign_schedule_ws_idx on campaign_schedule (workspace_id, campaign_id);

create trigger campaign_schedule_set_updated_at
    before update on campaign_schedule
    for each row execute function tp_touch_updated_at();


create table holiday_calendar (
    id                   uuid        primary key,
    workspace_id         uuid        not null references workspace(id) on delete cascade,
    name                 text        not null
        constraint holiday_calendar_name_len check (char_length(name) between 1 and 80),
    name_normalised      text        not null generated always as (lower(btrim(name))) stored,
    -- National-level only; regional coverage is an open risk (SPEC §8.2 U-19).
    country_code         char(2)
        constraint holiday_calendar_country_valid
            check (country_code is null or country_code ~ '^[A-Z]{2}$'),
    source               text        not null default 'manual'
        constraint holiday_calendar_source_valid check (source in ('preset', 'manual')),
    is_workspace_default boolean     not null default false,
    enabled              boolean     not null default true,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now(),

    constraint holiday_calendar_unique_name unique (workspace_id, name_normalised)
);

create unique index holiday_calendar_default_idx
    on holiday_calendar (workspace_id) where is_workspace_default;

create trigger holiday_calendar_set_updated_at
    before update on holiday_calendar
    for each row execute function tp_touch_updated_at();


create table holiday_date (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    holiday_calendar_id uuid        not null references holiday_calendar(id) on delete cascade,
    holiday_on          date        not null,
    name                text,
    recurring_annually  boolean     not null default false,
    created_at          timestamptz not null default now(),

    constraint holiday_date_unique unique (holiday_calendar_id, holiday_on)
);

-- The sending-day walker asks "is this date excluded for this campaign?"
create index holiday_date_lookup_idx
    on holiday_date (holiday_calendar_id, holiday_on);


create table campaign_holiday_calendar (
    campaign_id         uuid        not null references campaign(id) on delete cascade,
    holiday_calendar_id uuid        not null references holiday_calendar(id) on delete cascade,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    created_at          timestamptz not null default now(),

    primary key (campaign_id, holiday_calendar_id)
);

create index campaign_holiday_calendar_by_calendar_idx
    on campaign_holiday_calendar (workspace_id, holiday_calendar_id);
