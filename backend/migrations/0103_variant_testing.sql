-- =============================================================================
-- 0103  variant assignment, per-day outcomes, promotion record
-- =============================================================================

create table variant_assignment (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    campaign_id         uuid        not null references campaign(id) on delete cascade,
    sequence_step_id    uuid        not null references sequence_step(id) on delete cascade,
    sequence_variant_id uuid        not null references sequence_variant(id) on delete cascade,
    sequence_version_id uuid        not null references sequence_version(id) on delete cascade,
    lead_id             uuid        not null references lead(id) on delete cascade,
    variant_label       text        not null
        constraint variant_assignment_label_valid check (variant_label ~ '^[A-Z]$'),
    -- Why this lead got this variant. Replayable from the row alone.
    method              text        not null
        constraint variant_assignment_method_valid check (method in (
            'deterministic_hash', 'sticky_letter', 'daily_balance',
            'manual_override', 'promotion_override', 'holdout')),
    -- The exact inputs of the deterministic draw.
    assignment_salt     text        not null,
    assignment_hash     bytea       not null
        constraint variant_assignment_hash_len check (octet_length(assignment_hash) = 32),
    bucket              int         not null
        constraint variant_assignment_bucket_range check (bucket between 0 and 999999),
    decided_by_user_id  uuid        references app_user(id) on delete set null,
    note                text,
    assigned_at         timestamptz not null default now(),
    superseded_at       timestamptz,
    superseded_by_id    uuid        references variant_assignment(id) on delete set null,

    constraint variant_assignment_manual_needs_actor
        check (method <> 'manual_override' or decided_by_user_id is not null)
);

-- One live assignment per (campaign, step, lead); history is retained.
create unique index variant_assignment_live_idx
    on variant_assignment (campaign_id, sequence_step_id, lead_id)
    where superseded_at is null;

-- Variant statistics roll-up and the "who got B?" audit.
create index variant_assignment_by_variant_idx
    on variant_assignment (sequence_variant_id, assigned_at desc);
create index variant_assignment_lead_idx
    on variant_assignment (workspace_id, lead_id);


-- -----------------------------------------------------------------------------
-- variant_outcome_daily — upsert-counted, never read-modify-written.
-- Daily grain keeps cohorts comparable and makes daily balancing possible.
-- -----------------------------------------------------------------------------
create table variant_outcome_daily (
    sequence_variant_id uuid        not null references sequence_variant(id) on delete cascade,
    day_on              date        not null,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    campaign_id         uuid        not null references campaign(id) on delete cascade,
    sequence_step_id    uuid        not null references sequence_step(id) on delete cascade,
    sends               bigint      not null default 0 constraint variant_outcome_sends_nonneg check (sends >= 0),
    deliveries          bigint      not null default 0 constraint variant_outcome_deliveries_nonneg check (deliveries >= 0),
    bounces             bigint      not null default 0 constraint variant_outcome_bounces_nonneg check (bounces >= 0),
    replies             bigint      not null default 0 constraint variant_outcome_replies_nonneg check (replies >= 0),
    positive_replies    bigint      not null default 0 constraint variant_outcome_positive_nonneg check (positive_replies >= 0),
    opens               bigint      not null default 0 constraint variant_outcome_opens_nonneg check (opens >= 0),
    unique_opens        bigint      not null default 0 constraint variant_outcome_unique_opens_nonneg check (unique_opens >= 0),
    clicks              bigint      not null default 0 constraint variant_outcome_clicks_nonneg check (clicks >= 0),
    unique_clicks       bigint      not null default 0 constraint variant_outcome_unique_clicks_nonneg check (unique_clicks >= 0),
    unsubscribes        bigint      not null default 0 constraint variant_outcome_unsubs_nonneg check (unsubscribes >= 0),
    complaints          bigint      not null default 0 constraint variant_outcome_complaints_nonneg check (complaints >= 0),
    goals               bigint      not null default 0 constraint variant_outcome_goals_nonneg check (goals >= 0),
    updated_at          timestamptz not null default now(),

    primary key (sequence_variant_id, day_on)
);

create index variant_outcome_daily_step_idx
    on variant_outcome_daily (sequence_step_id, day_on);
create index variant_outcome_daily_campaign_idx
    on variant_outcome_daily (workspace_id, campaign_id, day_on);


-- -----------------------------------------------------------------------------
-- variant_promotion — the auditable record behind "Promoted variant B on 12 Aug
-- · P(best) 0.96 · 41 replies / 1,204 sends · Undo". Reversible for 14 days.
-- The maths lives in WP-08 only (SPEC §7.5).
-- -----------------------------------------------------------------------------
create table variant_promotion (
    id                     uuid        primary key,
    workspace_id           uuid        not null references workspace(id) on delete cascade,
    campaign_id            uuid        not null references campaign(id) on delete cascade,
    sequence_step_id       uuid        not null references sequence_step(id) on delete cascade,
    winner_variant_id      uuid        not null references sequence_variant(id) on delete cascade,
    runner_up_variant_id   uuid        references sequence_variant(id) on delete set null,
    metric                 text        not null
        constraint variant_promotion_metric_valid
            check (metric in ('reply_rate', 'positive_reply_rate', 'click_rate', 'open_rate')),
    p_best                 double precision not null
        constraint variant_promotion_p_best_range check (p_best >= 0.0 and p_best <= 1.0),
    winner_sends           bigint      not null constraint variant_promotion_winner_sends_nonneg check (winner_sends >= 0),
    winner_events          bigint      not null constraint variant_promotion_winner_events_nonneg check (winner_events >= 0),
    winner_wilson_low      double precision,
    winner_wilson_high     double precision,
    runner_up_sends        bigint,
    runner_up_events       bigint,
    holdout_rate           double precision not null default 0.10
        constraint variant_promotion_holdout_range check (holdout_rate >= 0.0 and holdout_rate <= 0.5),
    runtime_days           int         not null default 0,
    decided_by             text        not null
        constraint variant_promotion_decided_by_valid check (decided_by in ('auto', 'user')),
    decided_by_user_id     uuid        references app_user(id) on delete set null,
    -- Counts snapshot as evidence; read whole, never filtered on.
    evidence               jsonb       not null default '{}'::jsonb,
    promoted_at            timestamptz not null default now(),
    revert_deadline_at     timestamptz not null,
    reverted_at            timestamptz,
    reverted_by_user_id    uuid        references app_user(id) on delete set null,

    constraint variant_promotion_user_needs_actor
        check (decided_by <> 'user' or decided_by_user_id is not null),
    constraint variant_promotion_revert_after_promote
        check (revert_deadline_at > promoted_at)
);

-- At most one live promotion per step.
create unique index variant_promotion_live_idx
    on variant_promotion (sequence_step_id)
    where reverted_at is null;

create index variant_promotion_campaign_idx
    on variant_promotion (workspace_id, campaign_id, promoted_at desc);
