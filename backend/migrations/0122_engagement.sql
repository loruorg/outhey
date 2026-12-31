create table message_event (
    id                  uuid        not null,
    workspace_id        uuid        not null,
    occurred_at         timestamptz not null,          -- partition key
    kind                text        not null check (kind in
                            ('sent','delivered','deferred','failed','bounced','complained',
                             'opened','clicked','unsubscribed','replied','auto_replied',
                             'skipped','cancelled')),

    scheduled_send_id   uuid,
    send_attempt_id     uuid,
    message_id          uuid,
    thread_id           uuid,
    campaign_id         uuid,
    step_index          int,
    variant_id          uuid,
    mailbox_id          uuid,
    lead_id             uuid,

    -- Bot filtering. Machine and MPP events are STORED, never discarded: deleting them removes
    -- the ability to explain a number later (design-api §6.2).
    classified_as       text        check (classified_as is null or classified_as in
                            ('human','machine','mpp','unknown')),
    bot_reason          text        check (bot_reason is null or bot_reason in
                            ('head_request','known_scanner_ua','known_scanner_ip','too_soon',
                             'empty_ua','apple_mpp','prefetch')),
    link_index          int         check (link_index is null or link_index >= 0),
    tracked_link_id     uuid,
    -- Never a raw IP and never a raw UA string: /24 and /64 prefixes, and a UA hash.
    ip_prefix           inet,
    user_agent_sha256   bytea       check (user_agent_sha256 is null
                                           or octet_length(user_agent_sha256) = 32),
    token_key_id        text        check (token_key_id is null or token_key_id ~ '^v[0-9]{1,4}$'),
    token_expired       boolean     not null default false,
    -- MERGE ADDITION: fact_daily's grain includes provider_bucket and the rollup
    -- reads it from here (60 §13.3 item 2). Stamped at event time from the
    -- recipient domain's MX, because the mailbox's provider can change later.
    -- 0 other · 1 google · 2 microsoft · 3 yahoo · 4 self-hosted.
    provider_bucket     smallint    not null default 0
                            check (provider_bucket between 0 and 4),
    meta                jsonb       not null default '{}'::jsonb,

    primary key (id, occurred_at),
    constraint message_event_click_shape check (
        kind <> 'clicked' or link_index is not null),
    constraint message_event_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
) partition by range (occurred_at);

-- The rollup pass and every dashboard range scan.
create index message_event_occurred_brin on message_event using brin (occurred_at)
    with (pages_per_range = 32);
-- Per-campaign funnel, per-mailbox activity, per-lead timeline.
create index message_event_campaign_idx
    on message_event (workspace_id, campaign_id, kind, occurred_at desc)
    where campaign_id is not null;
create index message_event_mailbox_idx  on message_event (mailbox_id, kind, occurred_at desc)
    where mailbox_id is not null;
create index message_event_lead_idx      on message_event (workspace_id, lead_id, occurred_at desc)
    where lead_id is not null;
create index message_event_send_idx      on message_event (scheduled_send_id, occurred_at)
    where scheduled_send_id is not null;
-- The failure-first preset, which is the default view of the message log.
create index message_event_failure_idx
    on message_event (workspace_id, occurred_at desc)
    where kind in ('failed','bounced','complained','deferred');
-- Human-only rates: the partial keeps the index off the machine-open majority.
create index message_event_human_engagement_idx
    on message_event (workspace_id, kind, occurred_at desc)
    where classified_as = 'human' and kind in ('opened','clicked');

create table tracked_link (
    id             uuid        primary key,
    workspace_id   uuid        not null,
    campaign_id    uuid,
    variant_id     uuid,
    link_index     int         not null check (link_index >= 0),
    url            text        not null check (length(url) <= 8192),
    url_sha256     bytea       not null check (octet_length(url_sha256) = 32),
    label          text,                              -- anchor text, for the report column
    created_at     timestamptz not null default now(),
    constraint tracked_link_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint tracked_link_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete cascade,
    constraint tracked_link_variant_fk
        foreign key (variant_id) references sequence_variant (id) on delete cascade
);

create unique index tracked_link_slot_uidx
    on tracked_link (workspace_id, coalesce(variant_id, '00000000-0000-0000-0000-000000000000'::uuid),
                     link_index);
create index tracked_link_campaign_idx on tracked_link (workspace_id, campaign_id)
    where campaign_id is not null;

create table unsubscribe (
    id                    uuid        primary key,
    workspace_id          uuid        not null,
    lead_id               uuid,
    campaign_id           uuid,
    scheduled_send_id     uuid,
    send_attempt_id       uuid,
    thread_id             uuid,
    email_sha256          bytea       not null check (octet_length(email_sha256) = 32),
    method                text        not null check (method in
                              ('one_click_post','form_post','mailto','reply','manual','api',
                               'import')),
    scope                 text        not null default 'workspace'
        check (scope in ('workspace','campaign','sender_domain')),
    token_valid           boolean     not null default true,
    token_expired         boolean     not null default false,
    -- CASL wants a contact mechanism valid >= 60 days; our tokens live 400. A late opt-out is
    -- still honoured and flagged, because refusing it is worse than accepting it late.
    late                  boolean     not null default false,
    user_agent_sha256     bytea       check (user_agent_sha256 is null
                                             or octet_length(user_agent_sha256) = 32),
    ip_prefix             inet,
    suppression_entry_id  uuid,
    occurred_at           timestamptz not null default now(),
    constraint unsubscribe_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint unsubscribe_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint unsubscribe_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint unsubscribe_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete set null,
    constraint unsubscribe_attempt_fk
        foreign key (send_attempt_id) references send_attempt (id) on delete set null,
    constraint unsubscribe_thread_fk
        foreign key (thread_id) references thread (id) on delete set null,
    constraint unsubscribe_suppression_fk
        foreign key (suppression_entry_id) references suppression_entry (id) on delete set null
);

create index unsubscribe_ws_idx    on unsubscribe (workspace_id, occurred_at desc);
create index unsubscribe_email_idx on unsubscribe (workspace_id, email_sha256, occurred_at desc);
create index unsubscribe_campaign_idx on unsubscribe (workspace_id, campaign_id, occurred_at desc)
    where campaign_id is not null;
-- Repeat POSTs are idempotent at the endpoint; this proves it at the table.
create unique index unsubscribe_dedupe_uidx
    on unsubscribe (workspace_id, email_sha256, coalesce(campaign_id,
                    '00000000-0000-0000-0000-000000000000'::uuid), scope)
    where token_valid;
