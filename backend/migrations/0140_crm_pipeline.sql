create table pipeline (
    id                  uuid        primary key,
    workspace_id        uuid        not null,
    name                text        not null check (length(name) between 1 and 120),
    is_default          boolean     not null default false,
    auto_create_deals   boolean     not null default true,
    default_value_amount bigint     not null default 0 check (default_value_amount >= 0),
    default_currency    text        not null default 'usd' check (default_currency ~ '^[a-z]{3}$'),
    archived_at         timestamptz,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    constraint pipeline_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
);

create trigger pipeline_touch before update on pipeline
    for each row execute function tp_touch_updated_at();
create unique index pipeline_name_uidx on pipeline (workspace_id, lower(name));
create unique index pipeline_default_uidx on pipeline (workspace_id) where is_default;

create table pipeline_stage (
    id                uuid        primary key,
    workspace_id      uuid        not null,
    pipeline_id       uuid        not null,
    name              text        not null check (length(name) between 1 and 80),
    position          int         not null check (position >= 0),
    probability_pct   smallint    not null default 0 check (probability_pct between 0 and 100),
    is_won            boolean     not null default false,
    is_lost           boolean     not null default false,
    -- Nothing automated may move a deal past the entry stage on the strength of message text.
    entry_stage       boolean     not null default false,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    constraint pipeline_stage_terminal_shape check (not (is_won and is_lost)),
    constraint pipeline_stage_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint pipeline_stage_pipeline_fk
        foreign key (pipeline_id) references pipeline (id) on delete cascade
);

create trigger pipeline_stage_touch before update on pipeline_stage
    for each row execute function tp_touch_updated_at();
create unique index pipeline_stage_position_uidx on pipeline_stage (pipeline_id, position);
create unique index pipeline_stage_name_uidx on pipeline_stage (pipeline_id, lower(name));
create unique index pipeline_stage_entry_uidx on pipeline_stage (pipeline_id) where entry_stage;
create index pipeline_stage_pipeline_idx on pipeline_stage (pipeline_id, position);

create table deal (
    id                      uuid        primary key,
    workspace_id            uuid        not null,
    pipeline_id             uuid        not null,
    stage_id                uuid        not null,
    lead_id                 uuid,
    title                   text        not null check (length(title) between 1 and 240),
    value_amount            bigint      not null default 0 check (value_amount >= 0),
    value_currency          text        not null default 'usd' check (value_currency ~ '^[a-z]{3}$'),
    status                  text        not null default 'open' check (status in ('open','won','lost')),
    owner_user_id           uuid,
    expected_close_on       date,
    closed_at               timestamptz,
    lost_reason             text,

    -- Attribution: the number that justifies the spend. Campaign, step, variant and the exact
    -- reply that started it — which is what a thin CRM cannot give you.
    source_campaign_id      uuid,
    source_step_index       int,
    source_variant_id       uuid,
    source_thread_id        uuid,
    first_reply_message_id  uuid,                       -- no FK: §B.1
    first_reply_occurred_at timestamptz,
    attribution_model       text        not null default 'first_touch_campaign'
        check (attribution_model in ('first_touch_campaign','reply_campaign','last_touch_campaign')),
    created_by              text        not null default 'automatic'
        check (created_by in ('automatic','human','automation','api')),

    created_at              timestamptz not null default now(),
    updated_at              timestamptz not null default now(),

    constraint deal_closed_shape check ((status = 'open') = (closed_at is null)),
    constraint deal_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint deal_pipeline_fk
        foreign key (pipeline_id) references pipeline (id) on delete cascade,
    constraint deal_stage_fk
        foreign key (stage_id) references pipeline_stage (id) on delete restrict,
    constraint deal_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint deal_owner_fk
        foreign key (owner_user_id) references app_user (id) on delete set null,
    constraint deal_campaign_fk
        foreign key (source_campaign_id) references campaign (id) on delete set null,
    constraint deal_variant_fk
        foreign key (source_variant_id) references sequence_variant (id) on delete set null,
    constraint deal_thread_fk
        foreign key (source_thread_id) references thread (id) on delete set null
);

create trigger deal_touch before update on deal
    for each row execute function tp_touch_updated_at();
-- The board: one pipeline, stage columns, keyset within each.
create index deal_board_idx    on deal (pipeline_id, stage_id, updated_at desc);
create index deal_ws_idx       on deal (workspace_id, status, created_at desc);
create index deal_owner_idx    on deal (workspace_id, owner_user_id, updated_at desc)
    where owner_user_id is not null;
create index deal_lead_idx     on deal (workspace_id, lead_id) where lead_id is not null;
create index deal_campaign_idx on deal (workspace_id, source_campaign_id, created_at desc)
    where source_campaign_id is not null;
-- Auto-creation is once per (lead, campaign): a second positive label must not open a second deal.
create unique index deal_auto_uidx
    on deal (workspace_id, lead_id, source_campaign_id)
    where created_by = 'automatic' and lead_id is not null;

create table deal_stage_history (
    id            uuid        primary key,
    workspace_id  uuid        not null,
    deal_id       uuid        not null,
    stage_id      uuid        not null,
    from_stage_id uuid,
    entered_at    timestamptz not null default now(),
    left_at       timestamptz,
    moved_by_user_id uuid,
    source        text        not null default 'human'
        check (source in ('human','automation','classification','api')),
    note          text,
    constraint deal_stage_history_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint deal_stage_history_deal_fk
        foreign key (deal_id) references deal (id) on delete cascade,
    constraint deal_stage_history_stage_fk
        foreign key (stage_id) references pipeline_stage (id) on delete cascade,
    constraint deal_stage_history_from_fk
        foreign key (from_stage_id) references pipeline_stage (id) on delete set null,
    constraint deal_stage_history_user_fk
        foreign key (moved_by_user_id) references app_user (id) on delete set null
);

create index deal_stage_history_deal_idx on deal_stage_history (deal_id, entered_at);
create unique index deal_stage_history_open_uidx on deal_stage_history (deal_id) where left_at is null;
-- Stage-duration reporting reads the closed intervals per stage.
create index deal_stage_history_stage_idx on deal_stage_history (workspace_id, stage_id, entered_at desc);

do $$
declare t text;
begin
    foreach t in array array['pipeline','pipeline_stage','deal','deal_stage_history'] loop
        perform tp_apply_tenant_rls(t::regclass);
        execute format('grant select, insert, update, delete on %I to outhey_app', t);
    end loop;
end;
$$;

-- Slice 30 §9 left `sequence_step_action.pipeline_stage_id` un-FK'd because
-- `pipeline_stage` did not exist at 0103. It exists now.
alter table sequence_step_action add constraint sequence_step_action_pipeline_stage_fkey
    foreign key (pipeline_stage_id) references pipeline_stage(id) on delete set null;
