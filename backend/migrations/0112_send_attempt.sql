create table send_attempt (
    id                       uuid        primary key,
    workspace_id             uuid        not null,
    scheduled_send_id        uuid,                       -- set null: evidence outlives the plan
    attempt_no               int         not null check (attempt_no >= 1),
    claim_token              uuid        not null,       -- the fence held while this attempt ran
    claim_epoch              bigint      not null,

    -- Denormalised attribution, so a deleted campaign or lead does not erase the evidence.
    mailbox_id               uuid        not null,
    campaign_id              uuid,
    lead_id                  uuid,
    variant_id               uuid,
    step_index               int,

    -- THE transmission identity. One Message-ID is minted per attempt and never reused.
    mime_message_id          text        not null check (length(mime_message_id) between 3 and 998),
    -- What the provider actually sent, when it rewrote ours (Gmail/Exchange submission; U-18).
    -- Filled by the Sent-folder read-back, so threading survives the rewrite.
    provider_message_id      text,
    provider_thread_id       text,

    envelope_from            text        not null,
    envelope_to              text        not null,
    envelope_to_sha256       bytea       not null check (octet_length(envelope_to_sha256) = 32),
    verp_token               text,                       -- HMAC(send_attempt id); own-SMTP paths only
    transport                text        not null check (transport in
                                 ('smtp','oauth_smtp','gmail_api','graph_api','relay')),
    dkim_signed              boolean     not null default false,
    dkim_selector            text,
    body_bytes               int         check (body_bytes is null or body_bytes >= 0),

    started_at               timestamptz not null,
    finished_at              timestamptz,
    outcome                  text        check (outcome is null or outcome in
                                 ('accepted','rejected','deferred','indeterminate','aborted')),
    -- The whitelist result from design-backend §9.3 rule 4, stored rather than recomputed,
    -- because the classification is the thing an operator will dispute.
    definitely_not_delivered boolean     not null default false,
    failure_stage            text        check (failure_stage is null or failure_stage in
                                 ('dns','connect','tls','auth','ehlo','mail_from','rcpt_to',
                                  'data','body','post_dot','unknown')),
    smtp_code                int         check (smtp_code is null or smtp_code between 100 and 599),
    smtp_enhanced            text        check (smtp_enhanced is null
                                                or smtp_enhanced ~ '^[245]\.\d{1,3}\.\d{1,3}$'),
    smtp_response            text        check (smtp_response is null or length(smtp_response) <= 2048),
    error_kind               text,
    error_detail             jsonb,
    transcript_id            uuid,
    created_at               timestamptz not null default now(),

    constraint send_attempt_definite_shape check (
        not definitely_not_delivered or failure_stage is distinct from 'post_dot'),
    constraint send_attempt_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint send_attempt_scheduled_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete set null,
    constraint send_attempt_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete cascade,
    constraint send_attempt_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint send_attempt_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint send_attempt_variant_fk
        foreign key (variant_id) references sequence_variant (id) on delete set null
);

-- Transmission-level identity, two ways.
create unique index send_attempt_plan_attempt_uidx
    on send_attempt (scheduled_send_id, attempt_no)
    where scheduled_send_id is not null;
create unique index send_attempt_message_id_uidx
    on send_attempt (workspace_id, mime_message_id);

-- DSN and probe correlation on the provider's rewritten id.
create unique index send_attempt_provider_message_id_uidx
    on send_attempt (workspace_id, provider_message_id)
    where provider_message_id is not null;
-- VERP correlation, the strongest rung when we own the envelope sender.
create unique index send_attempt_verp_uidx
    on send_attempt (workspace_id, verp_token)
    where verp_token is not null;

create index send_attempt_mailbox_idx  on send_attempt (mailbox_id, started_at desc);
create index send_attempt_campaign_idx on send_attempt (workspace_id, campaign_id, started_at desc)
    where campaign_id is not null;
create index send_attempt_lead_idx     on send_attempt (workspace_id, lead_id, started_at desc)
    where lead_id is not null;
-- The failure-first view: every rejected or unresolved transmission, newest first.
create index send_attempt_failure_idx
    on send_attempt (workspace_id, started_at desc)
    where outcome in ('rejected','indeterminate','aborted');
-- Probabilistic DSN matching rung 3: recipient + time window.
create index send_attempt_recipient_idx
    on send_attempt (workspace_id, envelope_to_sha256, started_at desc);

create table send_decision (
    scheduled_send_id      uuid        primary key,
    workspace_id           uuid        not null,
    decided_at             timestamptz not null default now(),
    rule_set_version       text        not null,          -- the published rotation rule set version
    chosen_mailbox_id      uuid        not null,
    chosen_weight          double precision not null check (chosen_weight >= 0),
    candidate_count        int         not null check (candidate_count >= 0),
    -- {"daily_limit": 4, "esp_mismatch": 2, "quarantined": 1} — a histogram, not a list.
    rejection_histogram    jsonb       not null default '{}'::jsonb,
    -- Ordered rule ids that fired, from the published rotation_rule set.
    rules_applied          text[]      not null default '{}',
    -- Limits evaluated: [{"scope":"mailbox","key":"…","used":37,"ceiling":50,"window":"day"}, …]
    limits_evaluated       jsonb       not null default '[]'::jsonb,
    window_start           timestamptz,
    window_end             timestamptz,
    lead_timezone          text,
    thread_continuity      boolean     not null default false,
    sticky_mailbox         boolean     not null default false,
    -- The fully enumerated candidate list, kept only for a bounded recent window or a sample.
    -- NULL means "aged out"; the panel says so rather than pretending the detail never existed.
    candidates_detail      jsonb,
    candidates_detail_purged_at timestamptz,

    constraint send_decision_scheduled_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete cascade,
    constraint send_decision_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint send_decision_mailbox_fk
        foreign key (chosen_mailbox_id) references mailbox (id) on delete cascade
);

create index send_decision_mailbox_idx on send_decision (chosen_mailbox_id, decided_at desc);
create index send_decision_detail_purge_idx on send_decision (decided_at)
    where candidates_detail is not null;

create table smtp_transcript (
    id                   uuid        primary key,
    workspace_id         uuid        not null,
    send_attempt_id      uuid,
    mailbox_id           uuid        not null,
    started_at           timestamptz not null,
    finished_at          timestamptz,
    remote_addr          inet,
    remote_host          text,
    -- {"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384","peer_subject":"…","sans":[…]}
    tls                  jsonb,
    esmtp_capabilities   text[]      not null default '{}',
    -- [{"at_ms":12,"command":"MAIL FROM:<…>","code":250,"enhanced":"2.1.0","lines":["OK"]}, …]
    -- AUTH commands are stored as 'AUTH PLAIN <redacted 44 bytes>'. Redaction happens at
    -- construction, never at display: direct SQL access is a feature of this product.
    exchanges            jsonb       not null default '[]'::jsonb,
    final_code           int         check (final_code is null or final_code between 100 and 599),
    final_enhanced       text,
    final_lines          text[]      not null default '{}',
    body_bytes           int,

    -- Asymmetric capture (design-ux-flows §2.10.10). See §10 for the numbers.
    capture_class        text        not null check (capture_class in
                             ('failure','deferral','sample','full','pinned')),
    truncated            boolean     not null default false,
    truncation_reason    text        check (truncation_reason is null or truncation_reason in
                             ('exchange_count','line_length','total_bytes')),
    -- NULL = keep forever. Failures and deferrals are NULL by default; they are the diagnostic
    -- corpus and they are small.
    retain_until         timestamptz,
    pinned_incident_id   uuid,
    created_at           timestamptz not null default now(),

    constraint smtp_transcript_pin_shape check (
        capture_class <> 'pinned' or pinned_incident_id is not null),
    constraint smtp_transcript_truncation_shape check (
        truncated = (truncation_reason is not null)),
    constraint smtp_transcript_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint smtp_transcript_attempt_fk
        foreign key (send_attempt_id) references send_attempt (id) on delete cascade,
    constraint smtp_transcript_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete cascade,
    constraint smtp_transcript_incident_fk
        foreign key (pinned_incident_id) references incident (id) on delete set null
);

create unique index smtp_transcript_attempt_uidx
    on smtp_transcript (send_attempt_id) where send_attempt_id is not null;
create index smtp_transcript_mailbox_idx on smtp_transcript (mailbox_id, started_at desc);
create index smtp_transcript_purge_idx   on smtp_transcript (retain_until)
    where retain_until is not null;
create index smtp_transcript_incident_idx on smtp_transcript (pinned_incident_id)
    where pinned_incident_id is not null;

-- The transcript is written once and read rarely. TOAST the jsonb aggressively rather than
-- letting a 60 KiB exchange list inflate the main heap the failure view scans.
alter table smtp_transcript alter column exchanges set storage extended;

-- Circular reference resolved after both tables exist.
alter table send_attempt
    add constraint send_attempt_transcript_fk
    foreign key (transcript_id) references smtp_transcript (id) on delete set null;
