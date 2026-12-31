create table protection_rule (
    id                uuid        primary key,
    workspace_id      uuid        references workspace(id) on delete cascade,
    -- Stable identifier from flow-analytics §8.1: BOUNCE-CAMPAIGN, COMPLAINT, …
    code              text        not null check (code ~ '^[A-Z][A-Z0-9-]{2,39}$'),
    scope_kind        text        not null
        check (scope_kind in ('campaign','mailbox','domain','provider','recipient_domain',
                              'workspace','instance')),
    signal            text        not null,       -- hard_bounce_rate, complaint_rate, …
    -- The window is either a count of recent attempts/deliveries or a duration.
    window_kind       text        not null
        check (window_kind in ('attempts','delivered','duration_seconds','consecutive_checks')),
    window_size       int         not null check (window_size > 0),
    min_sample        int         not null default 0 check (min_sample >= 0),
    warn_threshold    numeric(10,6),
    act_threshold     numeric(10,6),
    -- Hysteresis: the clear condition sits strictly below the trigger so nothing flaps.
    clear_threshold   numeric(10,6),
    clear_sample      int         check (clear_sample is null or clear_sample >= 0),
    clear_duration_seconds int     check (clear_duration_seconds is null or clear_duration_seconds > 0),
    cooldown_seconds  int         not null default 0 check (cooldown_seconds >= 0),
    severity          text        not null default 'warning'
        check (severity in ('info','warning','critical')),
    action            text        not null default 'none'
        check (action in ('none','pause_campaign','quarantine_mailbox','halt_domain_provider',
                          'pause_domain_campaigns','remove_from_rotation','stop_campaign_sends',
                          'back_off_recipient_domain','reduce_provider_rate','block_send',
                          'pause_workspace_sending','raise_incident_only')),
    auto_action_enabled boolean   not null default true,
    enabled           boolean     not null default true,
    -- Built-in defaults (workspace_id IS NULL) are the shipped catalogue; a workspace
    -- row overrides one by `code`. Both are editable and both display their source.
    is_builtin        boolean     not null default false,
    notes             text        not null default '',
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    constraint protection_rule_builtin_scope check (is_builtin = (workspace_id is null)),
    constraint protection_rule_hysteresis check (
        clear_threshold is null or act_threshold is null or clear_threshold <= act_threshold)
);

create unique index protection_rule_builtin_uk on protection_rule (code)
    where workspace_id is null;
create unique index protection_rule_ws_uk on protection_rule (workspace_id, code)
    where workspace_id is not null;

alter table protection_rule enable row level security;
alter table protection_rule force  row level security;
-- Built-in rows are readable by every tenant (they are the shipped defaults and the
-- UI shows "inherited from instance default"); workspace rows are tenant-scoped.
create policy protection_rule_tenant on protection_rule
    using      (workspace_id is null or workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

insert into protection_rule
 (id, workspace_id, code, scope_kind, signal, window_kind, window_size, min_sample,
  warn_threshold, act_threshold, clear_threshold, clear_sample, clear_duration_seconds,
  cooldown_seconds, severity, action, is_builtin, notes)
values
 -- id values are UUIDv7 constants generated once and committed in the migration.
 ('01930000-0000-7000-8000-000000000001', null, 'BOUNCE-CAMPAIGN', 'campaign',
  'hard_bounce_rate', 'attempts', 200, 100, 0.020, 0.040, 0.015, 200, null, 21600,
  'critical', 'pause_campaign', true, ''),
 ('01930000-0000-7000-8000-000000000002', null, 'BOUNCE-MAILBOX', 'mailbox',
  'hard_bounce_rate', 'attempts', 200, 100, 0.030, 0.050, 0.020, 200, null, 21600,
  'critical', 'quarantine_mailbox', true, 'Warmup continues while quarantined.'),
 ('01930000-0000-7000-8000-000000000003', null, 'COMPLAINT', 'domain',
  'complaint_rate', 'delivered', 2000, 1000, 0.0010, 0.0030, 0.0005, 2000, null, 86400,
  'critical', 'halt_domain_provider', true, 'Acts below the provider never-exceed ceiling.'),
 ('01930000-0000-7000-8000-000000000004', null, 'AUTH-BROKEN', 'domain',
  'auth_check_failed', 'consecutive_checks', 3, 0, 1, 3, null, 2, null, 0,
  'critical', 'pause_domain_campaigns', true, ''),
 ('01930000-0000-7000-8000-000000000005', null, 'MAILBOX-DISCONNECTED', 'mailbox',
  'auth_failure', 'consecutive_checks', 3, 0, 1, 3, null, 1, null, 0,
  'critical', 'remove_from_rotation', true,
  'Escalates severity when workspace capacity drops more than 20%.'),
 ('01930000-0000-7000-8000-000000000006', null, 'WARMUP-REGRESSION', 'mailbox',
  'warmup_inbox_share_sigma', 'duration_seconds', 1209600, 50, 1.5, 2.0, 1.0, null, 259200,
  86400, 'warning', 'stop_campaign_sends', true, 'Warmup continues.'),
 ('01930000-0000-7000-8000-000000000007', null, 'BLOCK-DOMAIN', 'recipient_domain',
  'block_rate', 'duration_seconds', 3600, 50, 0.050, 0.150, 0.020, null, 3600, 7200,
  'warning', 'back_off_recipient_domain', true, 'Never suppresses leads.'),
 ('01930000-0000-7000-8000-000000000008', null, 'THROTTLED', 'provider',
  'throttle_rate', 'duration_seconds', 3600, 100, 0.100, 0.200, 0.050, null, 3600, 3600,
  'warning', 'reduce_provider_rate', true, ''),
 ('01930000-0000-7000-8000-000000000009', null, 'BLOCKLIST', 'domain',
  'blocklist_listing', 'consecutive_checks', 1, 0, 1, 2, null, 1, null, 0,
  'critical', 'quarantine_mailbox', true, 'Acts on a major list plus rising blocks.'),
 ('01930000-0000-7000-8000-00000000000a', null, 'TLS-FAILURE', 'mailbox',
  'tls_failure', 'consecutive_checks', 1, 0, 1, 1, null, 3, null, 3600,
  'warning', 'block_send', true, 'Acts only when "never send in the clear" is on.'),
 ('01930000-0000-7000-8000-00000000000b', null, 'UNSUB-SPIKE', 'campaign',
  'unsubscribe_rate_sigma', 'attempts', 500, 500, 2.0, null, 1.0, null, null, 86400,
  'info', 'none', true, 'Performance, not safety. Never auto-pauses.'),
 ('01930000-0000-7000-8000-00000000000c', null, 'REPLY-COLLAPSE', 'campaign',
  'reply_rate_sigma_below', 'attempts', 300, 300, 2.0, null, 1.0, null, null, 86400,
  'info', 'none', true,
  'Never auto-pauses. Auto-pause protects reputation, never performance.'),
 ('01930000-0000-7000-8000-00000000000d', null, 'CORRELATED-FAILURE', 'workspace',
  'correlated_mailbox_failure', 'duration_seconds', 900, 3, null, 0.60, null, null, null, 0,
  'critical', 'pause_workspace_sending', true,
  'One infrastructure incident instead of 200 mailbox incidents.'),
 ('01930000-0000-7000-8000-00000000000e', null, 'ROLLUP-LAG', 'instance',
  'analytics_rollup_lag_seconds', 'duration_seconds', 300, 0, 300, 1800, 60, null, null, 3600,
  'warning', 'raise_incident_only', true, ''),
 ('01930000-0000-7000-8000-00000000000f', null, 'QUEUE-BACKLOG', 'instance',
  'oldest_queued_age_seconds', 'duration_seconds', 300, 0, 300, 1800, 60, null, null, 3600,
  'warning', 'raise_incident_only', true, ''),
 ('01930000-0000-7000-8000-000000000010', null, 'DEAD-LETTER', 'instance',
  'dead_lettered_jobs', 'duration_seconds', 3600, 0, 1, 10, 0, null, null, 3600,
  'warning', 'raise_incident_only', true, '');

-- Hysteresis and cooldown state, one row per (rule, scope instance).
create table protection_rule_state (
    workspace_id        uuid        not null references workspace(id) on delete cascade,
    protection_rule_id  uuid        not null references protection_rule(id) on delete cascade,
    scope_kind          text        not null,
    scope_id            text        not null,
    last_evaluated_at   timestamptz not null,
    last_value          numeric(14,6),
    last_sample         int         check (last_sample is null or last_sample >= 0),
    consecutive_breaches int        not null default 0 check (consecutive_breaches >= 0),
    consecutive_clears   int        not null default 0 check (consecutive_clears   >= 0),
    cooldown_until      timestamptz,
    muted_until         timestamptz,
    primary key (workspace_id, protection_rule_id, scope_kind, scope_id)
);

alter table protection_rule_state set (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.05);

create table incident (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    protection_rule_id uuid        not null references protection_rule(id) on delete restrict,
    code               text        not null,     -- denormalised so history survives a rule edit
    scope_kind         text        not null,
    scope_id           text        not null,
    severity           text        not null check (severity in ('info','warning','critical')),
    state              text        not null default 'open'
        check (state in ('open','acknowledged','resolved','expired')),
    opened_at          timestamptz not null,
    triggered_value    numeric(14,6),
    threshold_value    numeric(14,6),
    sample_size        int         check (sample_size is null or sample_size >= 0),
    -- The evidence snapshot: inputs, windows, n, and the rule as it read at fire time.
    -- Stored, not recomputed, so §7.2's audit replays from what was actually seen.
    evidence           jsonb       not null,
    action_taken       text        not null default 'none',
    action_at          timestamptz,
    acknowledged_by    uuid        references app_user(id) on delete set null,
    acknowledged_at    timestamptz,
    resolved_at        timestamptz,
    resolution         text        check (resolution in ('auto_cleared','manual','expired','superseded')),
    -- Resume semantics (flow-analytics §8.3): the middle option is the default and
    -- full-rate resume requires a typed reason, recorded here.
    resume_mode        text        check (resume_mode in ('half_rate','full_rate','kept_paused')),
    resume_reason      text,
    resume_by          uuid        references app_user(id) on delete set null,
    resume_at          timestamptz,
    cooldown_until     timestamptz,
    constraint incident_resume_reason check (
        resume_mode <> 'full_rate' or (resume_reason is not null and length(resume_reason) >= 10)),
    constraint incident_resolved_shape check (
        (state = 'resolved') = (resolved_at is not null))
);

-- At most one live incident per (rule, scope). Flapping becomes structurally
-- impossible rather than merely discouraged.
create unique index incident_open_uk
    on incident (workspace_id, protection_rule_id, scope_kind, scope_id)
    where state in ('open','acknowledged');

create index incident_ws_open_idx on incident (workspace_id, opened_at desc)
    where state in ('open','acknowledged');
create index incident_ws_all_idx  on incident (workspace_id, opened_at desc);
create index incident_scope_idx   on incident (workspace_id, scope_kind, scope_id, opened_at desc);

alter table protection_rule_state enable row level security;
alter table protection_rule_state force  row level security;
alter table incident              enable row level security;
alter table incident              force  row level security;

create policy protection_rule_state_tenant on protection_rule_state
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
create policy incident_tenant on incident
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());
