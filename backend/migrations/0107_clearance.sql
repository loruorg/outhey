-- =============================================================================
-- 0107  clearance: the campaign-level pre-flight record
-- Binds (sequence version, sending policy, mailbox set, sending identity).
-- Audience revision is deliberately NOT in the key (design-ux-flows §2.8.9).
-- =============================================================================

create table clearance_run (
    id                        uuid        primary key,
    workspace_id              uuid        not null references workspace(id) on delete cascade,
    campaign_id               uuid        not null references campaign(id) on delete cascade,
    status                    text        not null default 'running'
        constraint clearance_run_status_valid
            check (status in ('running', 'cleared', 'blocked', 'stale', 'degraded', 'cancelled')),
    trigger                   text        not null
        constraint clearance_run_trigger_valid
            check (trigger in ('manual', 'edit', 'launch', 'nightly', 'api', 'refill')),

    -- The four bound facts.
    sequence_version_id       uuid        not null references sequence_version(id) on delete cascade,
    policy_revision           int         not null,
    mailbox_set_hash          bytea       not null
        constraint clearance_run_mailbox_hash_len check (octet_length(mailbox_set_hash) = 32),
    identity_hash             bytea       not null
        constraint clearance_run_identity_hash_len check (octet_length(identity_hash) = 32),
    -- sha256 over the four above. This is the hash `POST /campaigns/{id}/activate`
    -- must present; a stale hash is a 409.
    clearance_hash            bytea       not null
        constraint clearance_run_hash_len check (octet_length(clearance_hash) = 32),

    checks_total              int         not null default 0,
    checks_passed             int         not null default 0,
    blocking_count            int         not null default 0,
    warning_count             int         not null default 0,
    warning_acknowledged_count int        not null default 0,
    degraded_count            int         not null default 0,
    info_count                int         not null default 0,

    started_at                timestamptz not null default now(),
    finished_at               timestamptz,
    expires_at                timestamptz,
    invalidated_at            timestamptz,
    invalidation_reason       text
        constraint clearance_run_invalidation_reason_valid
            check (invalidation_reason is null or invalidation_reason in (
                'sequence_changed', 'policy_changed', 'mailbox_set_changed',
                'identity_changed', 'manual', 'superseded', 'expired')),
    started_by_user_id        uuid        references app_user(id) on delete set null,
    created_at                timestamptz not null default now(),

    constraint clearance_run_cleared_has_no_blockers
        check (status <> 'cleared' or blocking_count = 0),
    constraint clearance_run_invalidation_pair
        check ((invalidated_at is null) = (invalidation_reason is null))
);

-- At most one live clearance per exact campaign state.
create unique index clearance_run_live_idx
    on clearance_run (campaign_id, clearance_hash)
    where status = 'cleared' and invalidated_at is null;

create index clearance_run_campaign_idx
    on clearance_run (campaign_id, started_at desc);

-- The nightly re-verification sweep: cross-workspace, small, partial.
create index clearance_run_expiry_idx
    on clearance_run (expires_at)
    where status = 'cleared' and invalidated_at is null;

create index clearance_run_ws_idx on clearance_run (workspace_id, status, started_at desc);

-- Deferred pointer from 0100.
alter table campaign
    add constraint campaign_active_clearance_fk
        foreign key (active_clearance_run_id) references clearance_run(id) on delete set null;


-- -----------------------------------------------------------------------------
-- clearance_check — what was checked, when, what passed, what blocked.
-- One row per (run, code, subject): ~25 checks, fanned out per mailbox/domain.
-- -----------------------------------------------------------------------------
create table clearance_check (
    id               uuid        primary key,
    workspace_id     uuid        not null references workspace(id) on delete cascade,
    clearance_run_id uuid        not null references clearance_run(id) on delete cascade,
    code             text        not null
        constraint clearance_check_code_valid check (code in (
            -- sending identity
            'eligible_mailbox_present', 'spf_passing', 'dkim_verified', 'dmarc_present',
            'reply_ingestion_working', 'tracking_domain_ready', 'sender_identification_present',
            'mailbox_warmth', 'provider_mix',
            -- content
            'step_bodies_present', 'step_one_subject_present', 'variable_coverage',
            'render_check', 'unsubscribe_mechanism', 'spam_signal_scan', 'links_resolve',
            'spintax_valid', 'test_send_performed', 'unsubscribe_header_required',
            -- audience
            'audience_non_empty', 'suppression_overlap', 'suppression_import_present',
            'cross_campaign_overlap', 'duplicate_leads', 'verification_distribution',
            'timezone_coverage',
            -- capacity
            'capacity_vs_list_size', 'schedule_can_place_allocation',
            'followup_capacity', 'timezone_band_capacity', 'quota_available')),
    check_group      text        not null
        constraint clearance_check_group_valid
            check (check_group in ('sending_identity', 'content', 'audience', 'capacity')),
    severity         text        not null
        constraint clearance_check_severity_valid
            check (severity in ('blocking', 'warning', 'info')),
    -- 'degraded' is never 'pass'. A degraded blocking check keeps launch disabled
    -- but never halts an already-running campaign (design-ux-flows §2.8.9).
    outcome          text        not null
        constraint clearance_check_outcome_valid
            check (outcome in ('pass', 'fail', 'degraded', 'skipped')),
    subject_kind     text
        constraint clearance_check_subject_kind_valid
            check (subject_kind is null or subject_kind in (
                'campaign', 'mailbox', 'domain', 'tracking_domain', 'sequence_step',
                'sequence_variant', 'schedule', 'variable', 'segment')),
    subject_id       uuid,
    subject_label    text,
    observed         bigint,
    expected         bigint,
    message          text,
    -- Deep-link target for the Fix button: the control, not the tab.
    fix_target       text,
    evidence         jsonb       not null default '{}'::jsonb,
    duration_ms      int,
    checked_at       timestamptz not null default now()
);

create unique index clearance_check_unique_idx
    on clearance_check (clearance_run_id, code,
                        coalesce(subject_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- The blocker list, first blocker auto-expanded.
create index clearance_check_failures_idx
    on clearance_check (clearance_run_id, severity)
    where outcome in ('fail', 'degraded');

create index clearance_check_run_idx on clearance_check (clearance_run_id, check_group);
create index clearance_check_ws_code_idx on clearance_check (workspace_id, code, checked_at desc);


create table clearance_warning_ack (
    id                     uuid        primary key,
    workspace_id           uuid        not null references workspace(id) on delete cascade,
    campaign_id            uuid        not null references campaign(id) on delete cascade,
    clearance_run_id       uuid        not null references clearance_run(id) on delete cascade,
    code                   text        not null,
    note                   text,
    acknowledged_by_user_id uuid       not null references app_user(id) on delete restrict,
    acknowledged_at        timestamptz not null default now(),

    constraint clearance_warning_ack_unique unique (clearance_run_id, code)
);

create index clearance_warning_ack_campaign_idx
    on clearance_warning_ack (workspace_id, campaign_id, acknowledged_at desc);
