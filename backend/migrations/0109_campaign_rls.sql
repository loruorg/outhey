-- =============================================================================
-- 0109  RLS and grants for slice 30
-- design-ops-security §10.12: ENABLE + FORCE, policy keyed on
-- tp_current_workspace(), which is NULL when unset —
-- so a missing context yields zero rows rather than every row.
-- scripts/check-rls.sh (WP-02) fails CI on any workspace_id table missing this.
-- =============================================================================

alter table campaign                    enable row level security;
alter table campaign                    force  row level security;
create policy campaign_tenant on campaign
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_policy             enable row level security;
alter table campaign_policy             force  row level security;
create policy campaign_policy_tenant on campaign_policy
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_esp_routing_rule   enable row level security;
alter table campaign_esp_routing_rule   force  row level security;
create policy campaign_esp_routing_rule_tenant on campaign_esp_routing_rule
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_tag                enable row level security;
alter table campaign_tag                force  row level security;
create policy campaign_tag_tenant on campaign_tag
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_mailbox            enable row level security;
alter table campaign_mailbox            force  row level security;
create policy campaign_mailbox_tenant on campaign_mailbox
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_event              enable row level security;
alter table campaign_event              force  row level security;
create policy campaign_event_tenant on campaign_event
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_version            enable row level security;
alter table sequence_version            force  row level security;
create policy sequence_version_tenant on sequence_version
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_track              enable row level security;
alter table sequence_track              force  row level security;
create policy sequence_track_tenant on sequence_track
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_step               enable row level security;
alter table sequence_step               force  row level security;
create policy sequence_step_tenant on sequence_step
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_step_action        enable row level security;
alter table sequence_step_action        force  row level security;
create policy sequence_step_action_tenant on sequence_step_action
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_branch_condition   enable row level security;
alter table sequence_branch_condition   force  row level security;
create policy sequence_branch_condition_tenant on sequence_branch_condition
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_variant            enable row level security;
alter table sequence_variant            force  row level security;
create policy sequence_variant_tenant on sequence_variant
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_variant_attachment enable row level security;
alter table sequence_variant_attachment force  row level security;
create policy sequence_variant_attachment_tenant on sequence_variant_attachment
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table sequence_variable           enable row level security;
alter table sequence_variable           force  row level security;
create policy sequence_variable_tenant on sequence_variable
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_variable_coverage  enable row level security;
alter table campaign_variable_coverage  force  row level security;
create policy campaign_variable_coverage_tenant on campaign_variable_coverage
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table render_check_run            enable row level security;
alter table render_check_run            force  row level security;
create policy render_check_run_tenant on render_check_run
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table render_check_finding        enable row level security;
alter table render_check_finding        force  row level security;
create policy render_check_finding_tenant on render_check_finding
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table variant_assignment          enable row level security;
alter table variant_assignment          force  row level security;
create policy variant_assignment_tenant on variant_assignment
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table variant_outcome_daily       enable row level security;
alter table variant_outcome_daily       force  row level security;
create policy variant_outcome_daily_tenant on variant_outcome_daily
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table variant_promotion           enable row level security;
alter table variant_promotion           force  row level security;
create policy variant_promotion_tenant on variant_promotion
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table schedule_preset             enable row level security;
alter table schedule_preset             force  row level security;
create policy schedule_preset_tenant on schedule_preset
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table schedule_preset_window      enable row level security;
alter table schedule_preset_window      force  row level security;
create policy schedule_preset_window_tenant on schedule_preset_window
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_schedule           enable row level security;
alter table campaign_schedule           force  row level security;
create policy campaign_schedule_tenant on campaign_schedule
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table holiday_calendar            enable row level security;
alter table holiday_calendar            force  row level security;
create policy holiday_calendar_tenant on holiday_calendar
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table holiday_date                enable row level security;
alter table holiday_date                force  row level security;
create policy holiday_date_tenant on holiday_date
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_holiday_calendar   enable row level security;
alter table campaign_holiday_calendar   force  row level security;
create policy campaign_holiday_calendar_tenant on campaign_holiday_calendar
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table subsequence                 enable row level security;
alter table subsequence                 force  row level security;
create policy subsequence_tenant on subsequence
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table subsequence_trigger         enable row level security;
alter table subsequence_trigger         force  row level security;
create policy subsequence_trigger_tenant on subsequence_trigger
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_audience_rule      enable row level security;
alter table campaign_audience_rule      force  row level security;
create policy campaign_audience_rule_tenant on campaign_audience_rule
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_refill_run         enable row level security;
alter table campaign_refill_run         force  row level security;
create policy campaign_refill_run_tenant on campaign_refill_run
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table clearance_run               enable row level security;
alter table clearance_run               force  row level security;
create policy clearance_run_tenant on clearance_run
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table clearance_check             enable row level security;
alter table clearance_check             force  row level security;
create policy clearance_check_tenant on clearance_check
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table clearance_warning_ack       enable row level security;
alter table clearance_warning_ack       force  row level security;
create policy clearance_warning_ack_tenant on clearance_warning_ack
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

alter table campaign_lead_admission     enable row level security;
alter table campaign_lead_admission     force  row level security;
create policy campaign_lead_admission_tenant on campaign_lead_admission
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());

-- -----------------------------------------------------------------------------
-- Grants. `outhey_app` is created by WP-02 (0001-0059) and has no DDL, no
-- superuser and no BYPASSRLS.
-- -----------------------------------------------------------------------------
grant select, insert, update, delete on
    campaign, campaign_policy, campaign_esp_routing_rule, campaign_tag,
    campaign_mailbox,
    sequence_version, sequence_track, sequence_step, sequence_step_action,
    sequence_branch_condition, sequence_variant, sequence_variant_attachment,
    sequence_variable, campaign_variable_coverage,
    render_check_run, render_check_finding,
    variant_assignment, variant_outcome_daily, variant_promotion,
    schedule_preset, schedule_preset_window, campaign_schedule,
    holiday_calendar, holiday_date, campaign_holiday_calendar,
    subsequence, subsequence_trigger,
    campaign_audience_rule, campaign_refill_run,
    clearance_run, clearance_check,
    campaign_lead_admission
    to outhey_app;

-- Append-only surfaces: no UPDATE, no DELETE path from the application role.
grant select, insert on campaign_event, clearance_warning_ack to outhey_app;

-- Read-only analytics role (WP-02 ships the role itself).
grant select on
    campaign, campaign_policy, campaign_mailbox, campaign_event,
    sequence_version, sequence_track, sequence_step, sequence_variant,
    sequence_variable, campaign_variable_coverage,
    variant_assignment, variant_outcome_daily, variant_promotion,
    campaign_schedule, subsequence, campaign_audience_rule, campaign_refill_run,
    clearance_run, clearance_check, campaign_lead_admission
    to outhey_analytics_ro;

-- High-churn tables: the defaults are far too lazy for their update rate.
alter table campaign_lead_admission set (
    autovacuum_vacuum_scale_factor  = 0.02,
    autovacuum_analyze_scale_factor = 0.02,
    fillfactor                      = 85
);
alter table variant_outcome_daily set (
    autovacuum_vacuum_scale_factor  = 0.02,
    autovacuum_analyze_scale_factor = 0.02,
    fillfactor                      = 70          -- upsert-counted; HOT updates matter
);
alter table campaign set (fillfactor = 85);       -- activity_state churns every sweep
