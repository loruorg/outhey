create table inbound_artifact (
    id                uuid        primary key,
    workspace_id      uuid        not null,
    kind              text        not null check (kind in ('dsn','arf','raw_bounce','raw_complaint')),
    mailbox_id        uuid,
    raw               bytea,                          -- NULL after the retention pass
    byte_size         int         not null check (byte_size >= 0),
    stored_bytes      int         not null check (stored_bytes >= 0),
    sha256            bytea       not null check (octet_length(sha256) = 32),
    truncated         boolean     not null default false,
    -- Hard cap: 1 MiB stored per artefact. The machine-readable parts (message/delivery-status,
    -- message/feedback-report) are always within the first few KiB; the tail is the quoted
    -- original, which we already have.
    content_type      text,
    received_at       timestamptz not null,
    retain_until      timestamptz,                    -- default now() + 30 days (§10)
    purged_at         timestamptz,
    pinned_incident_id uuid,
    created_at        timestamptz not null default now(),

    constraint inbound_artifact_purge_shape check ((raw is null) = (purged_at is not null)),
    constraint inbound_artifact_size_shape check (stored_bytes <= byte_size),
    constraint inbound_artifact_truncation_shape check (truncated = (stored_bytes < byte_size)),
    constraint inbound_artifact_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint inbound_artifact_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete set null,
    constraint inbound_artifact_incident_fk
        foreign key (pinned_incident_id) references incident (id) on delete set null
);

create index inbound_artifact_purge_idx on inbound_artifact (retain_until)
    where retain_until is not null and purged_at is null and pinned_incident_id is null;
create index inbound_artifact_mailbox_idx on inbound_artifact (mailbox_id, received_at desc);
alter table inbound_artifact alter column raw set storage external;

create table bounce (
    id                   uuid        primary key,
    workspace_id         uuid        not null,

    -- Correlation targets. All nullable: an unmatched bounce is recorded against the receiving
    -- mailbox rather than guessed onto a send (research-deliverability §6.5 rung 4).
    scheduled_send_id    uuid,
    send_attempt_id      uuid,
    campaign_id          uuid,
    lead_id              uuid,
    mailbox_id           uuid        not null,
    message_id           uuid,                       -- the inbound DSN message (no FK: §B.1)
    message_occurred_at  timestamptz,

    recipient_email      text        not null,
    recipient_domain     text        not null,
    recipient_sha256     bytea       not null check (octet_length(recipient_sha256) = 32),

    source               text        not null check (source in
                             ('smtp_reply','dsn','arf','provider_api','heuristic')),
    -- RFC 3464 Action. 'delayed' is NOT a bounce; recording it as one is a common and
    -- damaging bug, so it is stored and excluded by the partial index below.
    dsn_action           text        check (dsn_action is null or dsn_action in
                             ('failed','delayed','delivered','relayed','expanded')),
    class                bounce_class not null,
    -- True when the classifier fell through to "5xx = hard" without a confirming signal.
    -- Suppression still happens, but the row is flagged for review rather than silently trusted.
    unconfirmed          boolean     not null default false,
    -- Sender-side blocks must never suppress the lead. This column is why.
    block_scope          text        check (block_scope is null or block_scope in
                             ('recipient','sender','ip','domain','content')),
    smtp_code            int         check (smtp_code is null or smtp_code between 400 and 599),
    enhanced_code        text        check (enhanced_code is null
                                            or enhanced_code ~ '^[245]\.\d{1,3}\.\d{1,3}$'),
    diagnostic_text      text,
    remote_mta           text,
    reporting_mta        text,
    -- Which classifier arm fired, so an argument about a misclassification is a lookup.
    classified_by        text        not null check (classified_by in
                             ('enhanced_code','sender_block_pattern','rate_limit_pattern',
                              'auth_pattern','unknown_user_pattern','basic_code','manual')),
    classifier_version   text        not null,

    correlation_method   text        not null check (correlation_method in
                             ('verp','original_message_id','provider_message_id','recipient_window',
                              'unmatched','manual')),
    correlation_confidence text      not null default 'high'
        check (correlation_confidence in ('high','medium','low')),

    suppressed           boolean     not null default false,
    suppression_entry_id uuid,
    soft_streak          int         not null default 0 check (soft_streak >= 0),
    escalated_to_hard    boolean     not null default false,
    artifact_id          uuid,
    occurred_at          timestamptz not null,
    created_at           timestamptz not null default now(),

    constraint bounce_block_shape check (
        class <> 'reputation' or block_scope in ('sender','ip','domain')),
    constraint bounce_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint bounce_scheduled_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete set null,
    constraint bounce_attempt_fk
        foreign key (send_attempt_id) references send_attempt (id) on delete set null,
    constraint bounce_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint bounce_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint bounce_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete cascade,
    constraint bounce_suppression_fk
        foreign key (suppression_entry_id) references suppression_entry (id) on delete set null,
    constraint bounce_artifact_fk
        foreign key (artifact_id) references inbound_artifact (id) on delete set null
);

-- One bounce per (attempt, recipient, source). A DSN redelivered by a retrying MTA is idempotent.
create unique index bounce_dedupe_uidx
    on bounce (send_attempt_id, recipient_sha256, source)
    where send_attempt_id is not null;

-- Every rate the protection registry computes is "hard bounces over sends in a window", so the
-- indexes are (scope, time) partials that exclude delayed DSNs.
create index bounce_mailbox_rate_idx on bounce (mailbox_id, occurred_at desc)
    where class = 'hard' and dsn_action is distinct from 'delayed';
create index bounce_campaign_rate_idx on bounce (workspace_id, campaign_id, occurred_at desc)
    where class = 'hard' and dsn_action is distinct from 'delayed';
create index bounce_domain_rate_idx on bounce (workspace_id, recipient_domain, occurred_at desc);
create index bounce_ws_recent_idx on bounce (workspace_id, occurred_at desc);
create index bounce_lead_idx on bounce (workspace_id, lead_id, occurred_at desc)
    where lead_id is not null;
-- The unmatched-bounce queue an operator must be able to see rather than have silently dropped.
create index bounce_unmatched_idx on bounce (workspace_id, occurred_at desc)
    where correlation_method = 'unmatched';
-- Soft-bounce escalation: consecutive 5.2.2 / 4.2.2 per recipient across >= 7 days.
create index bounce_soft_streak_idx on bounce (workspace_id, recipient_sha256, occurred_at desc)
    where class = 'soft';

create table complaint (
    id                    uuid        primary key,
    workspace_id          uuid        not null,
    -- RFC 5965 §7.3. Only 'abuse' and 'fraud' drive suppression. 'not-spam' is a POSITIVE
    -- signal and must never suppress; storing it is how that stays true after a refactor.
    feedback_type         text        not null check (feedback_type in
                              ('abuse','fraud','virus','other','not-spam')),
    scheduled_send_id     uuid,
    send_attempt_id       uuid,
    campaign_id           uuid,
    lead_id               uuid,
    mailbox_id            uuid,
    message_id            uuid,                      -- the ARF report itself (no FK: §B.1)
    message_occurred_at   timestamptz,

    reported_domain       text,
    reported_uri          text,
    source_ip             inet,
    original_mail_from    text,
    original_rcpt_to      text,
    original_rcpt_sha256  bytea       check (original_rcpt_sha256 is null
                                             or octet_length(original_rcpt_sha256) = 32),
    original_message_id   text,
    user_agent            text,
    arf_version           text,
    arrival_date          timestamptz,
    feedback_id_header    text,

    correlation_method    text        not null check (correlation_method in
                              ('verp','original_message_id','feedback_id','recipient_window',
                               'unmatched','manual')),
    suppressed            boolean     not null default false,
    suppression_entry_id  uuid,
    artifact_id           uuid,
    occurred_at           timestamptz not null,
    created_at            timestamptz not null default now(),

    constraint complaint_suppression_shape check (
        not suppressed or feedback_type in ('abuse','fraud')),
    constraint complaint_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint complaint_scheduled_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete set null,
    constraint complaint_attempt_fk
        foreign key (send_attempt_id) references send_attempt (id) on delete set null,
    constraint complaint_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint complaint_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint complaint_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete set null,
    constraint complaint_suppression_fk
        foreign key (suppression_entry_id) references suppression_entry (id) on delete set null,
    constraint complaint_artifact_fk
        foreign key (artifact_id) references inbound_artifact (id) on delete set null
);

create unique index complaint_dedupe_uidx
    on complaint (send_attempt_id, feedback_type)
    where send_attempt_id is not null;
create index complaint_ws_recent_idx on complaint (workspace_id, occurred_at desc);
create index complaint_mailbox_idx on complaint (mailbox_id, occurred_at desc)
    where mailbox_id is not null;
create index complaint_campaign_idx on complaint (workspace_id, campaign_id, occurred_at desc)
    where campaign_id is not null;
create index complaint_unmatched_idx on complaint (workspace_id, occurred_at desc)
    where correlation_method = 'unmatched';
