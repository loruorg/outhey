-- ---------------------------------------------------------------------------
-- 0086_health_signals.sql
-- ---------------------------------------------------------------------------

-- --- catalogue: the nine signals -------------------------------------------
-- Instance-level definitions with default thresholds. Workspace overrides live
-- in workspace_health_signal_policy. Both are returned by
-- GET /mailboxes/{id}/health so the number can be argued with.

create table health_signal (
    key                   text        primary key
                              check (key ~ '^[a-z][a-z0-9_]{2,47}$'),
    label                 text        not null,
    source_description    text        not null,   -- rendered verbatim in the audit panel
    window_kind           text        not null
                              check (window_kind in ('trailing_sends','trailing_hours','trailing_days','live')),
    window_value          integer     not null check (window_value >= 0),
    direction             text        not null
                              check (direction in ('lower_is_better','higher_is_better','binary_clear')),
    unit                  text        not null
                              check (unit in ('ratio','count','boolean','seconds')),
    threshold_warn        numeric(8,6),
    threshold_action      numeric(8,6),
    -- What happens at threshold_action. 'throttle_then_pause' is the two-stage
    -- response; 'pause' is immediate; 'trend' means it is reported, not acted on.
    action_at_threshold   text        not null
                              check (action_at_threshold in ('throttle_then_pause','pause','trend','defect')),
    -- Whether this signal can zero the rotation weight (a gate) or only reduce
    -- it (a multiplier). Reply-rate-like engagement signals do neither.
    affects_rotation      boolean     not null default true,
    is_gate               boolean     not null default false,
    -- Sample floor below which the signal reports no_data('insufficient_sample')
    -- rather than a number computed from four events.
    min_sample            integer     not null default 0 check (min_sample >= 0),
    -- The honest limit, printed on the ladder itself rather than in a footnote.
    stated_limit          text,
    unmeasurable_note     text,
    display_order         integer     not null default 100,
    active                boolean     not null default true
);

insert into health_signal
 (key, label, source_description, window_kind, window_value, direction, unit,
  threshold_warn, threshold_action, action_at_threshold, affects_rotation, is_gate, min_sample,
  stated_limit, unmeasurable_note, display_order) values
 ('hard_bounce_rate','Hard bounce rate','DSNs classified hard, divided by delivery attempts.','trailing_sends',500,'lower_is_better','ratio',
  0.020000,0.050000,'throttle_then_pause',true,false,50,null,null,10),
 ('policy_rejection_rate','Policy / reputation rejection rate','5.7.x replies and provider block strings, divided by delivery attempts.','trailing_hours',24,'lower_is_better','ratio',
  0.005000,0.020000,'pause',true,false,20,'The loudest available signal: a receiver telling us directly that it is refusing this mail.',null,20),
 ('complaint_rate','Complaint rate','ARF/FBL where enrolled, Google Postmaster where the operator connected it, and One-Click unsubscribes.','trailing_days',30,'lower_is_better','ratio',
  0.001000,0.002000,'pause',true,false,100,'Acts below the provider''s published never-exceed ceiling, never at it.',
  'Gmail publishes no per-message ARF feedback loop. Without Google Postmaster Tools connected, Gmail recipients are unmeasured for this signal.',30),
 ('auth_pass_rate','Authentication pass rate','DMARC aggregate report rows plus Authentication-Results on warmup mail we received back.','trailing_days',7,'higher_is_better','ratio',
  1.000000,1.000000,'defect',true,true,1,'Any value below 100% is a defect to fix, not a rate to tolerate.',
  'Requires DMARC aggregate report ingestion. With no reports arriving this reports no_data rather than 100%.',40),
 ('warmup_inbox_placement_rate','Warmup inbox placement','Where our own warmup mail landed in the mailboxes of our own pool: inbox, spam or missing.','trailing_days',7,'higher_is_better','ratio',
  0.900000,0.800000,'trend',true,false,30,
  'Measured only in mailboxes inside your own warmup pool. It is not a measurement of where your cold email lands at strangers. For that, use a placement test with your own seed mailboxes.',null,50),
 ('warmup_reply_rate','Warmup reply rate','Replies received from pool partners, divided by warmup messages sent.','trailing_days',7,'higher_is_better','ratio',
  0.150000,0.050000,'trend',false,false,30,'Reported, never an input to rotation.',null,60),
 ('deferral_rate','Deferral rate','4.x.x soft failures and retry depth. Deferrals precede blocks.','trailing_hours',24,'lower_is_better','ratio',
  0.050000,0.150000,'trend',true,false,20,null,null,70),
 ('blocklist_listings','Blocklist listings','DNSBL queries for the egress IP and the sending domain against the sources this workspace enabled.','trailing_hours',6,'binary_clear','count',
  0.000000,1.000000,'pause',true,true,0,null,
  'Reports no_data when the operator has enabled no blocklist source, because several sources prohibit automated queries from shared resolvers.',80),
 ('credential_validity','Credential validity','Last successful IMAP and SMTP authentication.','live',0,'binary_clear','boolean',
  null,1.000000,'pause',true,true,0,null,null,90);

create table workspace_health_signal_policy (
    workspace_id     uuid        not null references workspace (id) on delete cascade,
    signal_key       text        not null references health_signal (key) on delete cascade,
    threshold_warn   numeric(8,6),
    threshold_action numeric(8,6),
    enabled          boolean     not null default true,
    -- Multiplier applied when the signal is over threshold. <= 1.0 always;
    -- 0 means "this signal is a gate for this workspace".
    penalty_multiplier numeric(4,3)
                         check (penalty_multiplier is null or penalty_multiplier between 0 and 1),
    updated_by       uuid        references app_user (id) on delete set null,
    updated_at       timestamptz not null default now(),
    primary key (workspace_id, signal_key)
);

-- --- current value of each signal for each mailbox --------------------------

create table mailbox_health_signal (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    mailbox_id         uuid        not null references mailbox (id) on delete cascade,
    signal_key         text        not null references health_signal (key) on delete cascade,
    -- Every signal has an explicit no_data state. Rendering an unmeasured
    -- signal as 0.0% or 100% reproduces exactly the "reads healthy while mail
    -- is in spam" failure this whole design exists to kill.
    state              text        not null
                           check (state in ('measured','no_data','not_applicable')),
    no_data_reason     text
                           check (no_data_reason is null or no_data_reason in (
                               'insufficient_sample','no_feedback_loop','no_dmarc_reports',
                               'no_blocklist_source_enabled','not_yet_sent','ingestion_not_configured',
                               'provider_does_not_publish')),
    value              numeric(12,6),
    numerator          bigint      check (numerator is null or numerator >= 0),
    denominator        bigint      check (denominator is null or denominator >= 0),
    -- Share of the window's volume this measurement actually covers. 0.61 means
    -- "61% of this window's volume" and is rendered next to the number.
    coverage_rate      numeric(5,4)
                           check (coverage_rate is null or coverage_rate between 0 and 1),
    window_start       timestamptz,
    window_end         timestamptz,
    -- Thresholds snapshotted at evaluation time, so history does not rewrite
    -- itself when an operator edits the policy.
    threshold_warn     numeric(8,6),
    threshold_action   numeric(8,6),
    severity           text        not null default 'ok'
                           check (severity in ('ok','warn','critical','gate','unmeasured')),
    -- Evidence link. `evidence_count` MUST equal the number of rows the
    -- evidence query returns; a test asserts it (UX §2.5.4).
    evidence_kind      text
                           check (evidence_kind is null or evidence_kind in (
                               'bounce','smtp_transcript','dmarc_report_row','warmup_message',
                               'blocklist_listing','mailbox_probe','suppression_entry','none')),
    evidence_count     bigint      check (evidence_count is null or evidence_count >= 0),
    evidence_query     jsonb       not null default '{}'::jsonb,
    detail             text,
    model_version      text        not null default '1',
    computed_at        timestamptz not null default now(),

    constraint health_signal_state_value check (
        (state = 'measured' and value is not null)
        or (state <> 'measured' and value is null)
    ),
    constraint health_signal_no_data_reason check (
        (state = 'no_data') = (no_data_reason is not null)
    ),
    constraint health_signal_severity_unmeasured check (
        (state = 'measured') or severity in ('unmeasured','gate')
    ),
    constraint health_signal_denominator check (
        denominator is null or numerator is null or numerator <= denominator
    )
);

create unique index mailbox_health_signal_uk
    on mailbox_health_signal (mailbox_id, signal_key);

-- The Attention column: "the single worst signal, ranked by severity class".
-- Not an average, not a blend. no_data rows are excluded from the ranking,
-- which the partial predicate enforces at the index level.
create index mailbox_health_signal_attention_idx
    on mailbox_health_signal (workspace_id, severity, computed_at desc)
    where state = 'measured' and severity in ('warn','critical','gate');

create index mailbox_health_signal_key_idx
    on mailbox_health_signal (workspace_id, signal_key, severity);

-- 90 days of history with model-version markers, for the audit panel's chart.
create table mailbox_health_signal_sample (
    workspace_id   uuid        not null references workspace (id) on delete cascade,
    mailbox_id     uuid        not null references mailbox (id) on delete cascade,
    signal_key     text        not null references health_signal (key) on delete cascade,
    observed_on    date        not null,
    state          text        not null
                       check (state in ('measured','no_data','not_applicable')),
    value          numeric(12,6),
    numerator      bigint,
    denominator    bigint,
    coverage_rate  numeric(5,4),
    severity       text        not null
                       check (severity in ('ok','warn','critical','gate','unmeasured')),
    model_version  text        not null default '1',
    -- Annotations the audit chart renders as markers: quarantine, release,
    -- limit change, ramp reset.
    annotation     text,
    computed_at    timestamptz not null default now(),
    primary key (mailbox_id, signal_key, observed_on)
);

create index mailbox_health_signal_sample_ws_idx
    on mailbox_health_signal_sample (workspace_id, observed_on desc);

-- --- the rotation multiplier ladder ----------------------------------------
-- Append-only: one header row per computation, with its rungs. History for
-- free, and "what would change it" can replay a past computation with one
-- input replaced.

create table mailbox_rotation_weight (
    id                    uuid        primary key,
    workspace_id          uuid        not null references workspace (id) on delete cascade,
    mailbox_id            uuid        not null references mailbox (id) on delete cascade,
    -- The product of the rungs. Never above 1.0, never renormalised.
    weight                numeric(5,4) not null
                              check (weight between 0 and 1),
    is_current            boolean     not null default true,
    -- Coverage floor: where fewer than a stated share of signals are measured,
    -- rotation falls back to the conservative ramp allowance rather than an
    -- optimistic weight. Unmeasured never means favourable.
    measured_signal_count smallint    not null check (measured_signal_count >= 0),
    total_signal_count    smallint    not null check (total_signal_count > 0),
    coverage_floor_applied boolean    not null default false,
    fallback_allowance    integer     check (fallback_allowance is null or fallback_allowance >= 0),
    gate_applied          boolean     not null default false,
    gate_signal_key       text        references health_signal (key) on delete set null,
    gate_reason           text,
    model_version         text        not null default '1',
    computed_at           timestamptz not null default now(),

    constraint rotation_weight_gate_pair check (
        gate_applied = (gate_signal_key is not null or gate_reason is not null)
    ),
    constraint rotation_weight_gate_is_zero check (
        not gate_applied or weight = 0
    ),
    constraint rotation_weight_coverage check (
        measured_signal_count <= total_signal_count
    )
);

create unique index mailbox_rotation_weight_current_uk
    on mailbox_rotation_weight (mailbox_id)
    where is_current;

create index mailbox_rotation_weight_history_idx
    on mailbox_rotation_weight (mailbox_id, computed_at desc);

-- The rotation query reads this: workspace, current, non-zero.
create index mailbox_rotation_weight_pick_idx
    on mailbox_rotation_weight (workspace_id, weight desc)
    where is_current and weight > 0;

create table mailbox_rotation_rung (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace (id) on delete cascade,
    rotation_weight_id uuid        not null
                           references mailbox_rotation_weight (id) on delete cascade,
    rung_index         smallint    not null check (rung_index >= 0),
    signal_key         text        not null references health_signal (key) on delete restrict,
    -- NULL multiplier means UNMEASURED — rendered as an em dash, never as 1.00.
    -- Treating an unmeasured signal as neutral is the optimism this design
    -- refuses; the coverage floor on the header row is what handles it.
    multiplier         numeric(4,3)
                           check (multiplier is null or multiplier between 0 and 1),
    is_gate            boolean     not null default false,
    gate_reason        text,
    signal_state       text        not null
                           check (signal_state in ('measured','no_data','not_applicable')),
    signal_value       numeric(12,6),
    threshold_applied  numeric(8,6),
    -- Must equal the row count of the evidence query. Asserted by test.
    evidence_count     bigint      check (evidence_count is null or evidence_count >= 0),
    evidence_query     jsonb       not null default '{}'::jsonb,
    note               text,

    constraint rotation_rung_unmeasured_has_no_multiplier check (
        (signal_state = 'measured') = (multiplier is not null)
    ),
    constraint rotation_rung_gate_is_zero check (
        not is_gate or multiplier = 0 or multiplier is null
    ),
    constraint rotation_rung_gate_reason check (
        (is_gate) = (gate_reason is not null)
    )
);

create unique index mailbox_rotation_rung_uk
    on mailbox_rotation_rung (rotation_weight_id, signal_key);

create index mailbox_rotation_rung_order_idx
    on mailbox_rotation_rung (rotation_weight_id, rung_index);

-- Manual override, asymmetric by construction: lowering is cheap, raising is
-- expensive and expires. Refused outright while a gate cap applies.
create table mailbox_rotation_override (
    id            uuid        primary key,
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    mailbox_id    uuid        not null references mailbox (id) on delete cascade,
    direction     text        not null check (direction in ('lower','raise')),
    multiplier    numeric(4,3) not null check (multiplier between 0 and 1),
    reason        text,
    created_by    uuid        not null references app_user (id) on delete restrict,
    created_at    timestamptz not null default now(),
    expires_at    timestamptz not null,
    revoked_at    timestamptz,
    revoked_by    uuid        references app_user (id) on delete set null,

    -- Raising requires a typed reason and expires within 7 days.
    constraint rotation_override_raise_needs_reason check (
        direction = 'lower' or (reason is not null and length(reason) >= 10)
    ),
    constraint rotation_override_raise_expiry check (
        direction = 'lower' or expires_at <= created_at + interval '7 days'
    ),
    constraint rotation_override_expires_forward check (expires_at > created_at)
);

create unique index mailbox_rotation_override_live_uk
    on mailbox_rotation_override (mailbox_id)
    where revoked_at is null;

create index mailbox_rotation_override_expiry_idx
    on mailbox_rotation_override (expires_at)
    where revoked_at is null;

-- Vitals: the point-in-time snapshot POST /mailboxes/{id}/vitals returns.
-- Distinct from health signals: vitals is "does it work right now", signals are
-- "how has it been behaving".
create table mailbox_vitals (
    id                     uuid        primary key,
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    mailbox_id             uuid        not null references mailbox (id) on delete cascade,
    probe_id               uuid        references mailbox_probe (id) on delete set null,
    imap_ok                boolean     not null,
    imap_latency_ms        integer     check (imap_latency_ms is null or imap_latency_ms >= 0),
    smtp_ok                boolean     not null,
    smtp_latency_ms        integer     check (smtp_latency_ms is null or smtp_latency_ms >= 0),
    oauth_ok               boolean,
    quota_used_bytes       bigint      check (quota_used_bytes is null or quota_used_bytes >= 0),
    quota_limit_bytes      bigint      check (quota_limit_bytes is null or quota_limit_bytes >= 0),
    inbox_message_count    integer,
    sent_today             integer     not null default 0 check (sent_today >= 0),
    warmup_sent_today      integer     not null default 0 check (warmup_sent_today >= 0),
    tls_version            text,
    tls_cipher             text,
    tls_verified           boolean,
    observed_egress_ip     inet,
    warnings               text[]      not null default '{}',
    checked_at             timestamptz not null default now()
);

create index mailbox_vitals_idx
    on mailbox_vitals (mailbox_id, checked_at desc);

create index mailbox_vitals_workspace_idx
    on mailbox_vitals (workspace_id, checked_at desc);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('health_signal',
     'Seeded catalogue of the nine named health signals; thresholds per workspace live in workspace_health_signal_policy.');
