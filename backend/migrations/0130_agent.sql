create table agent (
    id                       uuid        primary key,
    workspace_id             uuid        not null,
    type                     text        not null
        check (type in ('reply','sales','deliverability','lead_finder')),
    name                     text        not null check (length(name) between 1 and 80),
    -- 'review' is the only mode a new agent can be in. Autonomy is earned (F.2), never a default.
    mode                     text        not null default 'review'
        check (mode in ('review','autonomous_scoped','paused')),
    enabled                  boolean     not null default false,

    -- Scope is label AND (campaign OR tag): an agency running one agent per client cannot
    -- express itself with labels alone.
    campaign_ids             uuid[]      not null default '{}',
    tag_ids                  uuid[]      not null default '{}',
    only_trigger_label_ids   uuid[]      not null default '{}',
    never_trigger_label_ids  uuid[]      not null default '{}',   -- evaluated last, always wins
    business_days_only       boolean     not null default true,
    handle_follow_ups        boolean     not null default false,
    max_replies_per_thread   int         not null default 2 check (max_replies_per_thread between 1 and 5),

    confidence_threshold     double precision not null default 0.75
        check (confidence_threshold between 0 and 1),
    monthly_token_cap        bigint      check (monthly_token_cap is null or monthly_token_cap > 0),
    monthly_spend_cap_micros bigint      check (monthly_spend_cap_micros is null
                                                or monthly_spend_cap_micros > 0),

    model_provider           text,                    -- 'anthropic' | 'openai_compatible' | …
    model_id                 text,
    prompt_version           text,
    brief_id                 uuid,
    knowledge                jsonb       not null default '{}'::jsonb,
    calendar                 jsonb,
    no_show_recovery         jsonb,
    slack_channel_id         text,
    refill_threshold         int,                     -- lead_finder only
    refill_query_id          uuid,                    -- lead_finder only

    -- Hash of every field above that changes behaviour. Recorded on every draft and every
    -- action, so "what was this agent configured to do when it sent that" is answerable.
    config_hash              text        not null,
    acknowledged_autonomy_by uuid,
    acknowledged_autonomy_at timestamptz,
    created_by_user_id       uuid,
    created_at               timestamptz not null default now(),
    updated_at               timestamptz not null default now(),

    constraint agent_autonomy_ack_shape check (
        mode <> 'autonomous_scoped' or acknowledged_autonomy_by is not null),
    constraint agent_lead_finder_shape check (
        type = 'lead_finder' or (refill_threshold is null and refill_query_id is null)),
    constraint agent_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_creator_fk
        foreign key (created_by_user_id) references app_user (id) on delete set null,
    constraint agent_ack_fk
        foreign key (acknowledged_autonomy_by) references app_user (id) on delete set null
);

create trigger agent_touch before update on agent
    for each row execute function tp_touch_updated_at();
create unique index agent_name_uidx on agent (workspace_id, lower(name));
create index agent_active_idx on agent (workspace_id, type) where enabled;
create index agent_campaigns_idx on agent using gin (campaign_ids);

create table agent_autonomy_grant (
    id                    uuid        primary key,
    workspace_id          uuid        not null,
    agent_id              uuid        not null,
    label_id              uuid        not null,
    -- 'earned' requires the measured gate; 'override' is an admin decision, logged and expiring.
    basis                 text        not null check (basis in ('earned','override')),
    approvals_counted     int         not null default 0 check (approvals_counted >= 0),
    heavy_edit_rate       double precision check (heavy_edit_rate is null
                                                  or heavy_edit_rate between 0 and 1),
    guardrail_hits        int         not null default 0 check (guardrail_hits >= 0),
    window_started_at     timestamptz,
    granted_by_user_id    uuid,
    granted_at            timestamptz not null default now(),
    expires_at            timestamptz not null,
    revoked_at            timestamptz,
    revoked_reason        text,
    constraint agent_autonomy_grant_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_autonomy_grant_agent_fk
        foreign key (agent_id) references agent (id) on delete cascade,
    constraint agent_autonomy_grant_label_fk
        foreign key (label_id) references lead_label (id) on delete cascade,
    constraint agent_autonomy_grant_user_fk
        foreign key (granted_by_user_id) references app_user (id) on delete set null
);

create unique index agent_autonomy_grant_live_uidx
    on agent_autonomy_grant (agent_id, label_id) where revoked_at is null;
create index agent_autonomy_grant_expiry_idx on agent_autonomy_grant (expires_at)
    where revoked_at is null;

create table agent_draft (
    id                     uuid        primary key,
    workspace_id           uuid        not null,
    agent_id               uuid        not null,
    thread_id              uuid        not null,
    inbound_message_id     uuid,                       -- no FK: §B.1
    inbound_occurred_at    timestamptz,
    lead_id                uuid,
    classification_id      uuid,

    status                 text        not null default 'pending' check (status in
                               ('pending','approved','sent','rejected','escalated','blocked',
                                'expired','superseded')),
    -- The draft exactly as generated, before any human edit. Immutable.
    generated_body_html    text        not null,
    generated_body_text    text,
    -- What was actually sent, when it was. NULL on every non-sent outcome.
    final_body_html        text,
    human_diff             text,
    edit_distance          int         check (edit_distance is null or edit_distance >= 0),
    heavily_edited         boolean     not null default false,

    confidence             double precision check (confidence is null or confidence between 0 and 1),
    escalation_reason      text        check (escalation_reason is null or escalation_reason in
                               ('guardrail_hard','confidence_medium','confidence_low','unmatched_thread',
                                'hostile_tone','legal_mention','security_mention','procurement_mention',
                                'press_mention','competitor_mention','reply_cap','budget','manual')),

    model_provider         text,
    model_id               text,
    prompt_version         text,
    prompt_sha256          bytea       check (prompt_sha256 is null or octet_length(prompt_sha256) = 32),
    agent_config_hash      text        not null,
    tokens_in              int         check (tokens_in is null or tokens_in >= 0),
    tokens_out             int         check (tokens_out is null or tokens_out >= 0),
    cost_micros            bigint      check (cost_micros is null or cost_micros >= 0),

    reviewer_user_id       uuid,
    reviewed_at            timestamptz,
    reject_reason          text,
    -- Approve-and-send carries the same 10-second undo window as a human send.
    undo_until             timestamptz,
    scheduled_message_id   uuid,
    scheduled_send_id      uuid,
    sla_notified_at        timestamptz,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),

    constraint agent_draft_sent_shape check (
        status <> 'sent' or (final_body_html is not null and scheduled_send_id is not null)),
    constraint agent_draft_escalated_shape check (
        status <> 'escalated' or escalation_reason is not null),
    constraint agent_draft_rejected_shape check (
        status <> 'rejected' or reviewer_user_id is not null),
    constraint agent_draft_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_draft_agent_fk
        foreign key (agent_id) references agent (id) on delete cascade,
    constraint agent_draft_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint agent_draft_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint agent_draft_classification_fk
        foreign key (classification_id) references classification (id) on delete set null,
    constraint agent_draft_reviewer_fk
        foreign key (reviewer_user_id) references app_user (id) on delete set null,
    constraint agent_draft_scheduled_message_fk
        foreign key (scheduled_message_id) references scheduled_message (id) on delete set null,
    constraint agent_draft_scheduled_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete set null
);

create trigger agent_draft_touch before update on agent_draft
    for each row execute function tp_touch_updated_at();

-- The review queue: pending first, oldest first, because an ageing draft is the problem.
create index agent_draft_queue_idx on agent_draft (workspace_id, created_at)
    where status = 'pending';
create index agent_draft_escalated_idx on agent_draft (workspace_id, created_at)
    where status = 'escalated';
create index agent_draft_agent_idx on agent_draft (agent_id, created_at desc);
create index agent_draft_thread_idx on agent_draft (thread_id, created_at desc);
-- One live draft per thread per agent; a re-run supersedes rather than duplicates.
create unique index agent_draft_live_uidx
    on agent_draft (agent_id, thread_id) where status in ('pending','escalated');
-- The undo sweep.
create index agent_draft_undo_idx on agent_draft (undo_until) where undo_until is not null;

create table agent_guardrail_check (
    id             uuid        primary key,
    workspace_id   uuid        not null,
    agent_draft_id uuid        not null,
    agent_id       uuid        not null,
    validator      text        not null check (validator in
                       ('stated_price','committed_time','fabricated_metric','suppressed_recipient',
                        'forbidden_label','cadence_breach','added_recipients','added_attachments',
                        'claims_to_be_human','unmatched_thread','commercial_vocabulary',
                        'bare_weekday','unsupported_claim','tone')),
    class          text        not null check (class in ('hard_block','soft_flag')),
    passed         boolean     not null,
    evidence_span  text,
    detail         jsonb       not null default '{}'::jsonb,
    checked_at     timestamptz not null default now(),
    constraint agent_guardrail_check_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_guardrail_check_draft_fk
        foreign key (agent_draft_id) references agent_draft (id) on delete cascade,
    constraint agent_guardrail_check_agent_fk
        foreign key (agent_id) references agent (id) on delete cascade
);

create index agent_guardrail_check_draft_idx on agent_guardrail_check (agent_draft_id);
-- Escalation-reason rates, per validator, over a window.
create index agent_guardrail_check_rate_idx
    on agent_guardrail_check (workspace_id, validator, checked_at desc) where not passed;

create table agent_action (
    id                 uuid        primary key,
    workspace_id       uuid        not null,
    agent_id           uuid        not null,
    agent_draft_id     uuid,
    thread_id          uuid,
    lead_id            uuid,
    action             text        not null check (action in
                           ('triggered','drafted','sent','edited','approved','rejected','escalated',
                            'blocked','skipped','disabled_self','budget_exhausted','error')),
    outcome            text        not null check (outcome in ('ok','blocked','error','no_op')),
    actor_user_id      uuid,                        -- null when the agent acted alone
    agent_config_hash  text,
    model_id           text,
    tokens_in          int,
    tokens_out         int,
    cost_micros        bigint,
    detail             jsonb       not null default '{}'::jsonb,
    occurred_at        timestamptz not null default now(),
    constraint agent_action_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_action_agent_fk
        foreign key (agent_id) references agent (id) on delete cascade,
    constraint agent_action_draft_fk
        foreign key (agent_draft_id) references agent_draft (id) on delete set null,
    constraint agent_action_thread_fk
        foreign key (thread_id) references thread (id) on delete set null,
    constraint agent_action_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint agent_action_user_fk
        foreign key (actor_user_id) references app_user (id) on delete set null
);

create index agent_action_agent_idx on agent_action (agent_id, occurred_at desc);
create index agent_action_ws_idx    on agent_action (workspace_id, occurred_at desc);
create index agent_action_thread_idx on agent_action (thread_id, occurred_at desc)
    where thread_id is not null;
-- involvement_rate and resolution_rate are computed from this log, never estimated.
create index agent_action_metric_idx on agent_action (agent_id, action, occurred_at desc);

create table agent_kill_switch (
    id                 uuid        primary key,
    workspace_id       uuid        not null,
    scope              text        not null check (scope in ('workspace','agent')),
    agent_id           uuid,
    active             boolean     not null default true,
    trigger            text        not null check (trigger in
                           ('operator','bounce_rate','complaint_rate','heavy_edit_rate',
                            'spend_cap','token_cap','provider_error')),
    engaged_by_user_id uuid,
    engaged_at         timestamptz not null default now(),
    reason             text,
    -- Sends cancelled because they had not entered an SMTP transaction. The banner names
    -- actor, time and this count; a number nobody can produce is a number nobody believes.
    held_count         int         not null default 0 check (held_count >= 0),
    evidence           jsonb       not null default '{}'::jsonb,
    released_by_user_id uuid,
    released_at        timestamptz,

    constraint agent_kill_switch_scope_shape check (
        (scope = 'agent') = (agent_id is not null)),
    constraint agent_kill_switch_release_shape check (
        active = (released_at is null)),
    constraint agent_kill_switch_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint agent_kill_switch_agent_fk
        foreign key (agent_id) references agent (id) on delete cascade,
    constraint agent_kill_switch_engager_fk
        foreign key (engaged_by_user_id) references app_user (id) on delete set null,
    constraint agent_kill_switch_releaser_fk
        foreign key (released_by_user_id) references app_user (id) on delete set null
);

-- At most one live workspace-wide switch and one live switch per agent. The send path reads
-- this with one index probe before every agent send.
create unique index agent_kill_switch_ws_live_uidx
    on agent_kill_switch (workspace_id) where active and scope = 'workspace';
create unique index agent_kill_switch_agent_live_uidx
    on agent_kill_switch (agent_id) where active and scope = 'agent';
create index agent_kill_switch_history_idx on agent_kill_switch (workspace_id, engaged_at desc);

do $$
declare t text;
begin
    foreach t in array array[
        'agent','agent_autonomy_grant','agent_draft','agent_guardrail_check',
        'agent_action','agent_kill_switch'
    ] loop
        perform tp_apply_tenant_rls(t::regclass);
        execute format('grant select, insert, update, delete on %I to outhey_app', t);
    end loop;
end;
$$;
