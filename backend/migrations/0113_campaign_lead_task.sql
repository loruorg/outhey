-- ---------------------------------------------------------------------------
-- MERGE ADDITION (§4.3 R-3). `campaign_lead` is SPEC §3.2's enrolment row. No
-- slice defined it: slice 30 declared the FKs that point *into* it (§9), slice 40
-- required its uniqueness index and its counter writes (§14.3), and slice 60's
-- rollup read it under the non-canonical name `campaign_lead`. It lands
-- here, in WP-09's range, because the sending engine owns enrolment state.
-- WP-09 may extend it; it may not rename it.
-- ---------------------------------------------------------------------------
create table campaign_lead (
    id                    uuid        primary key,
    workspace_id          uuid        not null references workspace(id) on delete cascade,
    campaign_id           uuid        not null references campaign(id) on delete cascade,
    lead_id               uuid        not null references lead(id) on delete cascade,

    state                 text        not null default 'pending'
        check (state in ('pending','in_sequence','paused','completed','stopped',
                         'bounced','replied','unsubscribed','failed')),
    stop_reason_code      text        references drop_reason(code) on delete restrict,

    -- Position in the step graph. All three point into WP-08's range.
    entered_sequence_version_id uuid  references sequence_version(id) on delete restrict,
    current_track_id      uuid        references sequence_track(id) on delete set null,
    current_step_id       uuid        references sequence_step(id) on delete set null,
    current_step_index    int         not null default 0 check (current_step_index >= 0),

    -- Sticky sending: the mailbox this person is pinned to for the whole sequence
    -- (workspace_preference.sticky_sending_accounts).
    pinned_mailbox_id     uuid        references mailbox(id) on delete set null,

    added_by_user_id      uuid        references app_user(id) on delete set null,
    added_via             text        not null default 'manual'
        check (added_via in ('manual','import','segment_subscription','evergreen_refill',
                             'api','automation','subsequence')),
    segment_subscription_id uuid      references segment_subscription(id) on delete set null,

    -- Once-only first-event stamps. Each is written by
    -- `UPDATE ... WHERE <col> IS NULL`, which is what makes slice 60's `leads_*`
    -- rollup measures additive (60 §5.4).
    first_contacted_at    timestamptz,
    last_contacted_at     timestamptz,
    first_opened_at       timestamptz,
    first_clicked_at      timestamptz,
    first_replied_at      timestamptz,
    first_positive_at     timestamptz,
    bounced_at            timestamptz,
    unsubscribed_at       timestamptz,

    next_send_at          timestamptz,
    entered_at            timestamptz not null default now(),
    completed_at          timestamptz,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint campaign_lead_stop_is_reasoned
        check (state <> 'stopped' or stop_reason_code is not null),
    constraint campaign_lead_completion_is_terminal
        check (completed_at is null or state in ('completed','stopped','bounced',
                                                 'replied','unsubscribed','failed'))
);

-- One membership per (campaign, lead). SPEC §3.2: the membership row.
create unique index campaign_lead_key on campaign_lead (campaign_id, lead_id);

-- Slice 40 §14.3 item 2, verbatim: the authoritative enforcement of "one person
-- is not emailed by two campaigns at once", gated by the F-206 preference. It is
-- a partial unique index over a workspace-prefixed table, so it is affordable.
create unique index campaign_lead_one_live_sequence_idx
    on campaign_lead (lead_id) where state = 'in_sequence';

-- The planner's due-set scan.
create index campaign_lead_due_idx
    on campaign_lead (campaign_id, next_send_at)
    where state = 'in_sequence' and next_send_at is not null;
-- "Which campaigns is this lead in", for the lead drawer.
create index campaign_lead_lead_idx on campaign_lead (workspace_id, lead_id, entered_at desc);
-- Cohort and funnel reads by step.
create index campaign_lead_step_idx on campaign_lead (campaign_id, current_step_id)
    where state = 'in_sequence';
create index campaign_lead_state_idx on campaign_lead (campaign_id, state, entered_at desc);
create index campaign_lead_mailbox_idx on campaign_lead (pinned_mailbox_id)
    where pinned_mailbox_id is not null and state = 'in_sequence';

create trigger campaign_lead_touch before update on campaign_lead
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('campaign_lead');
grant select, insert, update, delete on campaign_lead to outhey_app;
grant select on campaign_lead to outhey_analytics_ro;

-- ---------------------------------------------------------------------------
-- MERGE ADDITION (§4.3 R-4). `task` is SPEC §3.2's human action item, and slice
-- 30 §9 declares `task.sequence_step_id -> sequence_step.id` as an inbound FK a
-- later slice must provide. A `manual_task` step materialises one row here.
-- ---------------------------------------------------------------------------
create table task (
    id                uuid        primary key,
    workspace_id      uuid        not null references workspace(id) on delete cascade,
    title             text        not null check (length(btrim(title)) between 1 and 200),
    body              text,
    kind              text        not null default 'manual'
        check (kind in ('manual','sequence_step','call','linkedin','follow_up')),
    status            text        not null default 'open'
        check (status in ('open','done','skipped','cancelled')),
    due_on            date,
    due_at            timestamptz,
    assignee_user_id  uuid        references app_user(id) on delete set null,
    created_by_user_id uuid       references app_user(id) on delete set null,
    lead_id           uuid        references lead(id) on delete cascade,
    campaign_id       uuid        references campaign(id) on delete cascade,
    sequence_step_id  uuid        references sequence_step(id) on delete set null,
    campaign_lead_id  uuid        references campaign_lead(id) on delete cascade,
    completed_at      timestamptz,
    completed_by_user_id uuid     references app_user(id) on delete set null,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    constraint task_completion_is_paired
        check ((status in ('done','skipped')) = (completed_at is not null)),
    constraint task_sequence_step_has_membership
        check (kind <> 'sequence_step' or campaign_lead_id is not null)
);

-- A manual_task step produces exactly one task per enrolled lead; re-running the
-- step must not produce a second one.
create unique index task_sequence_step_key
    on task (campaign_lead_id, sequence_step_id)
    where sequence_step_id is not null;
-- "My tasks", the default inbox-side list.
create index task_assignee_open_idx
    on task (workspace_id, assignee_user_id, due_on)
    where status = 'open';
create index task_lead_idx on task (workspace_id, lead_id, created_at desc)
    where lead_id is not null;
create index task_due_idx on task (workspace_id, due_on) where status = 'open';

create trigger task_touch before update on task
    for each row execute function tp_touch_updated_at();

select tp_apply_tenant_rls('task');
grant select, insert, update, delete on task to outhey_app;
