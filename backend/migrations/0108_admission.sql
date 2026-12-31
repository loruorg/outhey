-- =============================================================================
-- 0108  per-lead admission at enqueue. One held lead never blocks a campaign.
-- Highest-volume table in this slice; partitioning plan in §7.
-- =============================================================================

create table campaign_lead_admission (
    id                  uuid        primary key,
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    campaign_id         uuid        not null references campaign(id) on delete cascade,
    lead_id             uuid        not null references lead(id) on delete cascade,
    sequence_step_id    uuid        not null references sequence_step(id) on delete cascade,
    sequence_version_id uuid        not null references sequence_version(id) on delete cascade,
    -- The clearance in force when the decision was taken, for audit.
    clearance_run_id    uuid        references clearance_run(id) on delete set null,

    decision            text        not null
        constraint campaign_lead_admission_decision_valid
            check (decision in ('admitted', 'held', 'excluded')),
    reason              text        not null
        constraint campaign_lead_admission_reason_valid check (reason in (
            'ok',
            -- render / coverage
            'missing_variable', 'render_failed', 'header_injection_blocked',
            -- contact policy
            'suppressed', 'unsubscribed', 'replied', 'company_replied', 'bounced',
            'auto_reply_deferred', 'goal_reached',
            -- data quality
            'invalid_address', 'risky_unverified', 'duplicate_lead', 'no_timezone',
            -- scope
            'excluded_by_other_campaign', 'manually_excluded', 'removed_from_list',
            'campaign_cap_reached', 'company_cap_reached', 'paused_lead')),
    -- The array that makes "which leads are missing {{company}}" an index scan.
    missing_variables   text[]      not null default '{}',
    detail              jsonb       not null default '{}'::jsonb,

    evaluation_count    int         not null default 1
        constraint campaign_lead_admission_eval_positive check (evaluation_count >= 1),
    first_decided_at    timestamptz not null default now(),
    decided_at          timestamptz not null default now(),
    -- Set when a previously held lead is enriched/fixed and admitted.
    resolved_at         timestamptz,

    constraint campaign_lead_admission_unique unique (campaign_id, lead_id, sequence_step_id),
    constraint campaign_lead_admission_ok_means_admitted
        check ((reason = 'ok') = (decision = 'admitted')),
    constraint campaign_lead_admission_missing_vars_scope
        check (cardinality(missing_variables) = 0 or reason = 'missing_variable')
);

-- The Audience "held" bucket, grouped by reason.
create index campaign_lead_admission_held_idx
    on campaign_lead_admission (campaign_id, reason, decided_at desc)
    where decision = 'held';

-- "Which leads are missing a value for this variable?" — GIN restricted to held
-- rows so the index stays a fraction of the table.
create index campaign_lead_admission_missing_vars_idx
    on campaign_lead_admission using gin (missing_variables)
    where decision = 'held';

-- Excluded bucket, same shape.
create index campaign_lead_admission_excluded_idx
    on campaign_lead_admission (campaign_id, reason, decided_at desc)
    where decision = 'excluded';

-- "Why was this lead not contacted?" from the lead detail screen.
create index campaign_lead_admission_lead_idx
    on campaign_lead_admission (workspace_id, lead_id, decided_at desc);

-- Re-evaluation sweep after an enrichment write.
create index campaign_lead_admission_unresolved_idx
    on campaign_lead_admission (campaign_id, sequence_step_id)
    where decision = 'held' and resolved_at is null;
