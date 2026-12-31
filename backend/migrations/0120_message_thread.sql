create table thread (
    id                    uuid        primary key,
    workspace_id          uuid        not null,

    subject               text,
    subject_normalised    text,
    -- Denormalised for the list view, which must not join four tables per row.
    participants          jsonb       not null default '[]'::jsonb,

    lead_id               uuid,                       -- null when unmatched or after lead erasure
    campaign_id           uuid,
    mailbox_id            uuid,
    provider_thread_id    text,

    folder                text        not null default 'primary'
        check (folder in ('primary','others','unmatched')),
    status                text        not null default 'open'
        check (status in ('open','handled','archived')),
    -- Which rung of the matching ladder attached this thread (design-ux-flows §2.9.6).
    -- Recorded so a wrong match is a debuggable bug rather than a mystery.
    match_method          text        check (match_method is null or match_method in
                              ('verp','in_reply_to','references','provider_message_id',
                               'provider_thread','thread_index','quoted_body','address',
                               'inference','manual','none')),
    match_confidence      text        check (match_confidence is null
                                             or match_confidence in ('high','medium','low')),
    match_signal_count    int         not null default 0 check (match_signal_count >= 0),

    label_id              uuid,                       -- current lead_label, whoever set it
    label_set_by          text        check (label_set_by is null
                                             or label_set_by in ('ai','rule','human','deterministic')),
    label_confidence      double precision check (label_confidence is null
                                                  or label_confidence between 0 and 1),
    assignee_user_id      uuid,

    message_count         int         not null default 0 check (message_count >= 0),
    unread_count          int         not null default 0 check (unread_count >= 0),
    note_count            int         not null default 0 check (note_count >= 0),
    has_attachments       boolean     not null default false,
    is_auto_reply         boolean     not null default false,
    muted                 boolean     not null default false,
    needs_you             boolean     not null default false,   -- the queue that empties
    snoozed_until         timestamptz,
    snooze_note           text,
    archived_at           timestamptz,
    deleted_at            timestamptz,                -- local delete; never deletes at the provider

    first_message_at      timestamptz,
    last_message_at       timestamptz,
    last_inbound_at       timestamptz,
    last_outbound_at      timestamptz,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint thread_unmatched_shape check (folder <> 'unmatched' or lead_id is null),
    constraint thread_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint thread_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint thread_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint thread_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete set null,
    constraint thread_label_fk
        foreign key (label_id) references lead_label (id) on delete set null,
    constraint thread_assignee_fk
        foreign key (assignee_user_id) references app_user (id) on delete set null
);

create trigger thread_touch before update on thread
    for each row execute function tp_touch_updated_at();

-- The inbox list is keyset-paginated on (last_message_at, id) under a folder/status filter.
create index thread_inbox_idx
    on thread (workspace_id, folder, last_message_at desc, id desc)
    where deleted_at is null;
-- `Needs you` — the default rail, and the one that must never scan.
create index thread_needs_you_idx
    on thread (workspace_id, last_message_at desc)
    where needs_you and deleted_at is null and archived_at is null;
create index thread_assignee_idx
    on thread (workspace_id, assignee_user_id, last_message_at desc)
    where deleted_at is null;
create index thread_unassigned_idx
    on thread (workspace_id, last_message_at desc)
    where assignee_user_id is null and deleted_at is null and archived_at is null;
create index thread_snoozed_idx  on thread (snoozed_until)
    where snoozed_until is not null;
create index thread_label_idx    on thread (workspace_id, label_id, last_message_at desc)
    where label_id is not null;
create index thread_lead_idx     on thread (workspace_id, lead_id, last_message_at desc)
    where lead_id is not null;
create index thread_campaign_idx on thread (workspace_id, campaign_id, last_message_at desc)
    where campaign_id is not null;
create index thread_mailbox_idx  on thread (workspace_id, mailbox_id, last_message_at desc);
create unique index thread_provider_uidx
    on thread (mailbox_id, provider_thread_id)
    where provider_thread_id is not null;

alter table thread set (fillfactor = 85);   -- counters and flags are updated on every message

create table thread_participant (
    thread_id         uuid        not null,
    email_normalised  text        not null,
    workspace_id      uuid        not null,
    display_name      text,
    role              text        not null check (role in ('lead','mailbox','cc','other')),
    first_seen_at     timestamptz not null default now(),
    last_seen_at      timestamptz not null default now(),
    message_count     int         not null default 1 check (message_count >= 0),
    primary key (thread_id, email_normalised),
    constraint thread_participant_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint thread_participant_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
);

create index thread_participant_email_idx
    on thread_participant (workspace_id, email_normalised, last_seen_at desc);

create table message (
    id                    uuid        not null,
    workspace_id          uuid        not null,
    occurred_at           timestamptz not null,          -- partition key; sent_at or received_at
    thread_id             uuid,
    mailbox_id            uuid,
    direction             message_direction not null,

    -- Threading headers, verbatim as they appeared.
    mime_message_id       text,
    in_reply_to           text,
    reference_ids         text[]      not null default '{}',
    provider_message_id   text,
    provider_thread_id    text,
    provider_uid          bigint,                        -- IMAP UID within provider_folder
    provider_folder       text,
    uid_validity          bigint,

    subject               text,
    subject_normalised    text,                          -- reply/forward prefixes stripped, folded
    from_email            text        not null,
    from_name             text,
    to_emails             text[]      not null default '{}',
    cc_emails             text[]      not null default '{}',
    bcc_emails            text[]      not null default '{}',
    reply_to_email        text,
    return_path           text,                          -- '<>' is the null return path, kept verbatim

    body_text             text,
    body_html             text,
    snippet               text        check (snippet is null or length(snippet) <= 400),
    -- Normalised hash of the quoted region, for reconstruction rung 4 (clients that drop References).
    quoted_body_sha256    bytea       check (quoted_body_sha256 is null
                                             or octet_length(quoted_body_sha256) = 32),
    -- Selected headers only: Auto-Submitted, Precedence, X-Auto-Response-Suppress, List-Id,
    -- Thread-Index, Thread-Topic, Authentication-Results, Feedback-ID, Content-Type. Not the lot.
    headers               jsonb       not null default '{}'::jsonb,
    size_bytes            int         check (size_bytes is null or size_bytes >= 0),
    has_attachments       boolean     not null default false,
    is_auto_reply         boolean     not null default false,
    is_dsn                boolean     not null default false,
    is_arf                boolean     not null default false,

    -- Outbound provenance. Nullable: an inbound message has none, and a message outlives the
    -- campaign and the lead that produced it (design-api §4.14.1).
    scheduled_send_id     uuid,
    send_attempt_id       uuid,
    campaign_id           uuid,
    step_index            int,
    variant_id            uuid,
    lead_id               uuid,

    read_at               timestamptz,
    sent_at               timestamptz,
    received_at           timestamptz,
    raw_available         boolean     not null default false,
    created_at            timestamptz not null default now(),

    search_tsv            tsvector generated always as (
                              to_tsvector('simple'::regconfig,
                                  coalesce(subject, '') || ' ' ||
                                  coalesce(from_name, '') || ' ' ||
                                  coalesce(from_email, '') || ' ' ||
                                  coalesce(left(body_text, 100000), ''))
                          ) stored,

    primary key (id, occurred_at),
    constraint message_direction_shape check (
        (direction = 'outbound' and sent_at is not null)
        or (direction = 'inbound' and received_at is not null)),
    constraint message_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint message_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete set null,
    constraint message_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint message_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint message_thread_fk
        foreign key (thread_id) references thread (id) on delete set null
) partition by range (occurred_at);

-- Indexes are declared on the parent; Postgres creates and maintains one per partition.
-- The thread pane: every message of one thread, oldest first.
create index message_thread_idx        on message (thread_id, occurred_at)
    where thread_id is not null;
-- Reconstruction rung 2: "is this In-Reply-To one of ours?"
create index message_mime_id_idx       on message (workspace_id, mime_message_id)
    where mime_message_id is not null;
create index message_provider_id_idx   on message (workspace_id, provider_message_id)
    where provider_message_id is not null;
create index message_provider_thread_idx on message (mailbox_id, provider_thread_id)
    where provider_thread_id is not null;
-- IMAP incremental sync cursor.
create index message_provider_uid_idx  on message (mailbox_id, provider_folder, provider_uid)
    where provider_uid is not null;
-- Reconstruction rung 4.
create index message_quoted_hash_idx   on message (workspace_id, quoted_body_sha256)
    where quoted_body_sha256 is not null;
-- Reconstruction rung 5 and the lead timeline.
create index message_lead_idx          on message (workspace_id, lead_id, occurred_at desc)
    where lead_id is not null;
create index message_from_idx          on message (workspace_id, from_email, occurred_at desc);
create index message_mailbox_idx       on message (mailbox_id, occurred_at desc);
create index message_campaign_idx      on message (workspace_id, campaign_id, occurred_at desc)
    where campaign_id is not null;
-- Outbound provenance lookups from the send path and the probe.
create index message_scheduled_send_idx on message (scheduled_send_id)
    where scheduled_send_id is not null;
-- `q=` is full-text over bodies, not just subject and sender (design-api §4.14.2).
create index message_search_idx        on message using gin (search_tsv);
-- Analytics scans the range, not individual rows: BRIN is ~1000× smaller than the B-tree here.
create index message_occurred_brin     on message using brin (occurred_at)
    with (pages_per_range = 64);

create table message_raw (
    message_id     uuid        not null,
    occurred_at    timestamptz not null,          -- same partition key as `message`
    workspace_id   uuid        not null,
    raw            bytea,                          -- NULL once the retention pass has dropped bytes
    byte_size      int         not null check (byte_size >= 0),
    sha256         bytea       not null check (octet_length(sha256) = 32),
    truncated      boolean     not null default false,
    capture_class  text        not null check (capture_class in
                       ('failure','dsn','arf','complaint','sample','full','pinned')),
    retain_until   timestamptz,                    -- NULL = keep for the life of the partition
    purged_at      timestamptz,
    created_at     timestamptz not null default now(),
    primary key (message_id, occurred_at),
    constraint message_raw_purge_shape check ((raw is null) = (purged_at is not null)),
    constraint message_raw_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
) partition by range (occurred_at);

create index message_raw_purge_idx on message_raw (retain_until)
    where retain_until is not null and purged_at is null;
alter table message_raw alter column raw set storage external;   -- already compressed at ingest

create table message_attachment (
    id             uuid        not null,
    message_id     uuid        not null,
    occurred_at    timestamptz not null,          -- same partition key as `message`
    workspace_id   uuid        not null,
    filename       text        not null check (length(filename) <= 512),
    content_type   text        not null,
    byte_size      int         not null check (byte_size >= 0),
    content_id     text,
    inline         boolean     not null default false,
    sha256         bytea       not null check (octet_length(sha256) = 32),
    storage_key    text,                           -- storage/<workspace_uuid>/<object_uuid>
    scan_result    text        check (scan_result is null or scan_result in
                       ('not_scanned','clean','infected','error','skipped_too_large')),
    scanned_at     timestamptz,
    purged_at      timestamptz,
    created_at     timestamptz not null default now(),
    primary key (id, occurred_at),
    constraint message_attachment_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
) partition by range (occurred_at);

create index message_attachment_message_idx on message_attachment (message_id, occurred_at);
create index message_attachment_sha_idx     on message_attachment (workspace_id, sha256);

-- Every Message-ID we know maps to a message and a thread: ours as minted, the provider's after
-- rewrite (rung 2b — without it a whole class of Exchange-hosted mailboxes silently loses
-- threading), and every id seen in an inbound References chain whose message we have not stored.
create table message_identifier (
    workspace_id     uuid        not null,
    mime_message_id  text        not null check (length(mime_message_id) between 3 and 998),
    kind             text        not null check (kind in
                         ('minted','provider_rewritten','observed','referenced')),
    message_id       uuid,                            -- null for 'referenced' ids we never stored
    message_occurred_at timestamptz,
    thread_id        uuid,
    send_attempt_id  uuid,
    first_seen_at    timestamptz not null default now(),
    primary key (workspace_id, mime_message_id, kind),
    constraint message_identifier_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint message_identifier_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint message_identifier_attempt_fk
        foreign key (send_attempt_id) references send_attempt (id) on delete set null
);

create index message_identifier_thread_idx on message_identifier (thread_id);
create index message_identifier_message_idx on message_identifier (message_id)
    where message_id is not null;

-- The References ladder, one row per hop, so the JWZ walk is a query and a late-arriving parent
-- re-parents its children without re-parsing anything.
create table message_reference (
    workspace_id       uuid        not null,
    child_message_id   uuid        not null,
    child_occurred_at  timestamptz not null,
    position           int         not null check (position >= 0),   -- 0 = oldest ancestor
    parent_mime_message_id text    not null,
    is_in_reply_to     boolean     not null default false,
    resolved_message_id uuid,                                        -- set when the parent is ours
    primary key (child_message_id, position),
    constraint message_reference_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade
);

create index message_reference_parent_idx
    on message_reference (workspace_id, parent_mime_message_id);
create index message_reference_unresolved_idx
    on message_reference (workspace_id, parent_mime_message_id)
    where resolved_message_id is null;

-- Unmatched inbound: the top three candidates with the signal that suggested each, which is what
-- /inbox/unmatched renders. Rows are deleted when the thread is attached or dismissed.
create table thread_match_candidate (
    thread_id     uuid        not null,
    rank          smallint    not null check (rank between 1 and 5),
    workspace_id  uuid        not null,
    lead_id       uuid,
    campaign_id   uuid,
    signal        text        not null check (signal in
                      ('address','quoted_body','subject','provider_thread','thread_index',
                       'domain','name','prior_thread')),
    score         double precision not null check (score between 0 and 1),
    evidence      jsonb       not null default '{}'::jsonb,
    created_at    timestamptz not null default now(),
    primary key (thread_id, rank),
    constraint thread_match_candidate_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint thread_match_candidate_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint thread_match_candidate_lead_fk
        foreign key (lead_id) references lead (id) on delete cascade,
    constraint thread_match_candidate_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete cascade
);

create index thread_match_candidate_lead_idx on thread_match_candidate (workspace_id, lead_id)
    where lead_id is not null;

create table thread_assignment (
    id                 uuid        primary key,
    workspace_id       uuid        not null,
    thread_id          uuid        not null,
    from_user_id       uuid,
    to_user_id         uuid,                            -- null = unassigned
    assigned_by_user_id uuid,
    source             text        not null default 'human'
        check (source in ('human','rule','round_robin','agent_escalation')),
    reason             text,
    created_at         timestamptz not null default now(),
    constraint thread_assignment_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint thread_assignment_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint thread_assignment_from_fk
        foreign key (from_user_id) references app_user (id) on delete set null,
    constraint thread_assignment_to_fk
        foreign key (to_user_id) references app_user (id) on delete set null,
    constraint thread_assignment_by_fk
        foreign key (assigned_by_user_id) references app_user (id) on delete set null
);

create index thread_assignment_thread_idx on thread_assignment (thread_id, created_at desc);
create index thread_assignment_user_idx
    on thread_assignment (workspace_id, to_user_id, created_at desc)
    where to_user_id is not null;

create table thread_note (
    id               uuid        primary key,
    workspace_id     uuid        not null,
    thread_id        uuid        not null,
    author_user_id   uuid,
    body             text        not null check (length(body) between 1 and 20000),
    mentions         uuid[]      not null default '{}',
    edited_at        timestamptz,
    deleted_at       timestamptz,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),
    constraint thread_note_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint thread_note_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint thread_note_author_fk
        foreign key (author_user_id) references app_user (id) on delete set null
);

create trigger thread_note_touch before update on thread_note
    for each row execute function tp_touch_updated_at();
create index thread_note_thread_idx on thread_note (thread_id, created_at)
    where deleted_at is null;
create index thread_note_mentions_idx on thread_note using gin (mentions);

create table reply_macro (
    id             uuid        primary key,
    workspace_id   uuid        not null,
    name           text        not null check (length(name) between 1 and 120),
    shortcut       text        check (shortcut is null or length(shortcut) between 1 and 32),
    subject        text,
    body_html      text        not null,
    shared         boolean     not null default false,
    owner_user_id  uuid,
    use_count      int         not null default 0 check (use_count >= 0),
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    constraint reply_macro_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint reply_macro_owner_fk
        foreign key (owner_user_id) references app_user (id) on delete set null
);

create trigger reply_macro_touch before update on reply_macro
    for each row execute function tp_touch_updated_at();
create unique index reply_macro_shortcut_uidx
    on reply_macro (workspace_id, lower(shortcut)) where shortcut is not null;
create index reply_macro_name_idx on reply_macro (workspace_id, name);

create table scheduled_message (
    id                  uuid        primary key,
    workspace_id        uuid        not null,
    scheduled_send_id   uuid        not null,
    thread_id           uuid,
    mailbox_id          uuid        not null,
    lead_id             uuid,
    in_reply_to_message_id uuid,                     -- the inbound message being answered
    to_emails           text[]      not null check (cardinality(to_emails) between 1 and 50),
    cc_emails           text[]      not null default '{}' check (cardinality(cc_emails) <= 20),
    bcc_emails          text[]      not null default '{}' check (cardinality(bcc_emails) <= 20),
    subject             text,
    body_html           text        not null check (length(body_html) <= 524288),
    body_text           text,
    attachment_file_ids uuid[]      not null default '{}'
                            check (cardinality(attachment_file_ids) <= 10),
    macro_id            uuid,
    composed_by_user_id uuid,
    composed_by_agent_id uuid,
    source              text        not null check (source in ('human','agent','automation')),
    send_at             timestamptz not null,
    -- The 10-second undo window a human send gets, and which approve-and-send gets too.
    undo_until          timestamptz,
    cancelled_at        timestamptz,
    cancelled_by_user_id uuid,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    constraint scheduled_message_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint scheduled_message_send_fk
        foreign key (scheduled_send_id) references scheduled_send (id) on delete cascade,
    constraint scheduled_message_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint scheduled_message_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete cascade,
    constraint scheduled_message_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint scheduled_message_macro_fk
        foreign key (macro_id) references reply_macro (id) on delete set null,
    constraint scheduled_message_user_fk
        foreign key (composed_by_user_id) references app_user (id) on delete set null,
    constraint scheduled_message_canceller_fk
        foreign key (cancelled_by_user_id) references app_user (id) on delete set null
);

create trigger scheduled_message_touch before update on scheduled_message
    for each row execute function tp_touch_updated_at();
create unique index scheduled_message_send_uidx on scheduled_message (scheduled_send_id);
create index scheduled_message_thread_idx on scheduled_message (thread_id, send_at desc)
    where thread_id is not null;
create index scheduled_message_pending_idx on scheduled_message (workspace_id, send_at)
    where cancelled_at is null;

alter table scheduled_send
    add constraint scheduled_send_thread_fk
    foreign key (thread_id) references thread (id) on delete cascade;
