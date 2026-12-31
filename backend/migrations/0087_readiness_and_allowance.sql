-- ---------------------------------------------------------------------------
-- 0087_readiness_and_allowance.sql
-- ---------------------------------------------------------------------------

create table readiness_gate (
    key              text        primary key
                         check (key ~ '^[a-z][a-z0-9_]{2,47}$'),
    family           text        not null
                         check (family in ('connection','authentication','warmup','compliance','reputation')),
    label            text        not null,
    evidence_label   text        not null,   -- what the panel shows as proof
    -- 'hard' blocks campaign sending. 'conditional' blocks on a MEASURED
    -- failure but only warns when the measurement is absent — the G2 rule.
    hardness         text        not null
                         check (hardness in ('hard','conditional','advisory','informational')),
    default_threshold jsonb      not null default '{}'::jsonb,
    fix_hint         text        not null,
    docs_url         text,
    display_order    integer     not null default 100,
    active           boolean     not null default true
);

insert into readiness_gate (key, family, label, evidence_label, hardness, default_threshold, fix_hint, display_order) values
 ('imap_smtp_authenticate','connection','IMAP and SMTP authenticate','Last probe, with the server''s verbatim response','hard','{}',
  'Re-enter credentials or re-authorise the mailbox.',10),
 ('external_auth_verdict','authentication','External authentication verdict','A cross-provider seed delivery''s Authentication-Results, or DMARC aggregate rows covering this egress IP','conditional','{}',
  'Add a seed mailbox at another provider, or configure DMARC aggregate report ingestion.',20),
 ('domain_publishes_dmarc','authentication','Domain publishes DMARC','The DMARC record as found','hard','{}',
  'Publish a _dmarc TXT record for the sending domain.',30),
 ('list_unsubscribe_configured','compliance','List-Unsubscribe and One-Click configured','Tracking host and unsubscribe endpoint','hard','{}',
  'Set an active tracking domain for this mailbox.',40),
 ('sender_identity_set','compliance','From-name set and signature carries no links','The stored signature','advisory','{}',
  'Set a sender name; remove links from the signature.',50),
 ('reverse_dns_matches_helo','reputation','Egress IP has reverse DNS matching HELO','The probe''s Received chain','advisory','{}',
  'Informational on Google and Microsoft egress; actionable on your own MTA.',60),
 ('not_blocklisted','reputation','Egress IP and domain not on enabled blocklists','The list, listing reason and delisting URL','advisory','{}',
  'Follow the delisting process for the named list.',70),
 ('ramp_day_started','warmup','Ramp day at least 1','First successful outbound of any class','informational','{"required": 1}',
  'Enable warmup, or send a verified test message, to start the ramp.',80),
 ('days_warming','warmup','Days in warmup','Warmup start date and accrued ramp days','hard','{"required": 14}',
  'Keep warmup running. Idle days do not accrue.',90),
 ('current_daily_volume','warmup','Warmup daily volume reached','Today''s effective allowance','hard','{"required": 20}',
  'Let the ramp continue, or raise the ramp ceiling.',100),
 ('cumulative_pool_sends','warmup','Cumulative pool sends','Count of warmup messages sent','hard','{"required": 150}',
  'Keep warmup running, or add mailboxes to the pool so more pairings are available.',110),
 ('pool_placement_ratio','warmup','Pool inbox placement ratio','Warmup messages by placement over 7 days','hard','{"required": 0.90}',
  'Fix authentication first; placement in your own pool follows it.',120),
 ('spam_placement_trend','warmup','Spam placement trend not rising','Daily spam placement, last 7 days','hard','{"required_max_slope": 0}',
  'Investigate content and authentication before raising volume.',130),
 ('distinct_partner_domains','warmup','Distinct partner domains engaged','Pairings in the last 7 days','hard','{"required": 8}',
  'Add mailboxes on more domains to the pool, or accept the smaller pool''s cap.',140),
 ('no_recent_auth_errors','connection','No recent authentication errors','Probe history, last 7 days','hard','{"required_max": 0}',
  'Resolve the credential or token failure.',150),
 ('pool_sufficiently_sized','warmup','Pool large enough for the configured volume','Pool participant count versus daily limit','advisory','{}',
  'Add mailboxes or seed mailboxes to the pool. Volume is capped rather than faked.',160);

create table workspace_readiness_gate_policy (
    workspace_id      uuid        not null references workspace (id) on delete cascade,
    gate_key          text        not null references readiness_gate (key) on delete cascade,
    enabled           boolean     not null default true,
    hardness_override text
                          check (hardness_override is null
                                 or hardness_override in ('hard','conditional','advisory','informational')),
    threshold         jsonb,
    updated_by        uuid        references app_user (id) on delete set null,
    updated_at        timestamptz not null default now(),
    primary key (workspace_id, gate_key)
);

create table mailbox_readiness_state (
    id             uuid        primary key,
    workspace_id   uuid        not null references workspace (id) on delete cascade,
    mailbox_id     uuid        not null references mailbox (id) on delete cascade,
    gate_key       text        not null references readiness_gate (key) on delete cascade,
    outcome        text        not null
                       check (outcome in ('pass','fail','unverified','no_data','not_applicable')),
    -- Snapshot of the hardness that was in force, so a later policy edit does
    -- not retroactively change why a mailbox was blocked.
    hardness       text        not null
                       check (hardness in ('hard','conditional','advisory','informational')),
    blocking       boolean     not null default false,
    value          jsonb       not null default '{}'::jsonb,
    threshold      jsonb       not null default '{}'::jsonb,
    detail         text,
    evidence       jsonb       not null default '{}'::jsonb,
    evidence_count bigint      check (evidence_count is null or evidence_count >= 0),
    finding_code   text        references dns_finding_code (code) on delete set null,
    evaluated_at   timestamptz not null default now(),
    last_pass_at   timestamptz,
    last_fail_at   timestamptz,
    eta_days       integer     check (eta_days is null or eta_days >= 0),

    -- 'conditional' means a measured failure blocks and an absent measurement
    -- only warns. That rule is expressible as a constraint, so it cannot drift.
    constraint readiness_blocking_rule check (
        blocking = (
            (hardness = 'hard' and outcome = 'fail')
            or (hardness = 'conditional' and outcome = 'fail')
        )
    )
);

create unique index mailbox_readiness_state_uk
    on mailbox_readiness_state (mailbox_id, gate_key);

-- "Which gate is holding this mailbox" and "which mailboxes are held".
create index mailbox_readiness_blocking_idx
    on mailbox_readiness_state (workspace_id, gate_key)
    where blocking;

create index mailbox_readiness_mailbox_idx
    on mailbox_readiness_state (mailbox_id, outcome);

-- --- daily allowance --------------------------------------------------------
-- One stored row per mailbox per day, so every past day's ceiling is auditable
-- against what was actually sent (UX §2.5.2). Ramp is a number of emails, never
-- a percentage.

create table mailbox_allowance (
    workspace_id        uuid        not null references workspace (id) on delete cascade,
    mailbox_id          uuid        not null references mailbox (id) on delete cascade,
    on_date             date        not null,
    -- Ramp day, and whether it accrued. A day accrues on any day the mailbox
    -- completed at least one successful outbound of any class, warmup included.
    -- Idle days do not accrue.
    ramp_day            integer     not null check (ramp_day >= 0),
    accrued             boolean     not null default false,
    accrual_reason      text
                            check (accrual_reason is null or accrual_reason in (
                                'warmup_send','test_send','seed_send','warm_audience_send','campaign_send','idle')),
    ramp_start          integer     not null check (ramp_start >= 0),
    ramp_step           integer     not null check (ramp_step >= 0),
    ramp_ceiling        integer     not null check (ramp_ceiling >= 0),
    penalty_multiplier  numeric(4,3) not null default 1.000
                            check (penalty_multiplier between 0 and 1),
    base_allowance      integer     not null check (base_allowance >= 0),
    effective_allowance integer     not null check (effective_allowance >= 0),
    -- Warmup volume is reserved off the top: campaigns cannot starve it.
    warmup_reserved     integer     not null default 0 check (warmup_reserved >= 0),
    campaign_allowance  integer     not null check (campaign_allowance >= 0),
    -- Which cap actually bound the result. Named so the panel can say it.
    limiting_factor     text        not null
                            check (limiting_factor in (
                                'ramp','mailbox_daily_limit','domain_ceiling','provider_ceiling',
                                'pool_size','penalty_multiplier','rotation_weight','none')),
    campaign_sent       integer     not null default 0 check (campaign_sent >= 0),
    warmup_sent         integer     not null default 0 check (warmup_sent >= 0),
    computed_at         timestamptz not null default now(),

    primary key (mailbox_id, on_date),
    constraint mailbox_allowance_split check (
        campaign_allowance + warmup_reserved <= effective_allowance
    ),
    constraint mailbox_allowance_accrual_reason check (
        accrued = (accrual_reason is not null and accrual_reason <> 'idle')
    )
);

create index mailbox_allowance_workspace_idx
    on mailbox_allowance (workspace_id, on_date desc);

create index mailbox_allowance_date_idx
    on mailbox_allowance (on_date desc);

-- Measured ramp skip (UX §2.5.2), recorded rather than silently applied.
create table mailbox_ramp_import (
    id                        uuid        primary key,
    workspace_id              uuid        not null references workspace (id) on delete cascade,
    mailbox_id                uuid        not null references mailbox (id) on delete cascade,
    -- Counted only messages with DISTINCT EXTERNAL recipient domains and
    -- provider-set Received/Message-ID evidence. INTERNALDATE is ignored.
    external_domains_counted  integer     not null check (external_domains_counted >= 0),
    messages_counted          integer     not null check (messages_counted >= 0),
    observed_sustained_rate   integer     not null check (observed_sustained_rate >= 0),
    -- Always half the observed rate, and never above the applicable ceiling.
    halved_rate               integer     not null check (halved_rate >= 0),
    applied_start             integer     not null check (applied_start >= 0),
    bound_by                  text        not null
                                  check (bound_by in ('halving','mailbox_ceiling','domain_ceiling','refused_domain_too_new')),
    refused_reason            text,
    window_start              timestamptz not null,
    window_end                timestamptz not null,
    created_by                uuid        references app_user (id) on delete set null,
    created_at                timestamptz not null default now(),

    constraint ramp_import_halving check (halved_rate <= observed_sustained_rate),
    constraint ramp_import_applied_le_halved check (applied_start <= halved_rate)
);

create index mailbox_ramp_import_idx
    on mailbox_ramp_import (mailbox_id, created_at desc);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('readiness_gate',
     'Seeded catalogue of readiness gates; per-workspace policy lives in workspace_readiness_gate_policy.');
