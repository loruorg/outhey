-- ---------------------------------------------------------------------------
-- 0085_imap_sync.sql
-- IMAP incremental fetch state, designed to survive a UIDVALIDITY change
-- without re-downloading the folder.
-- ---------------------------------------------------------------------------

create table mailbox_folder (
    id                    uuid        primary key,
    workspace_id          uuid        not null
                              references workspace (id) on delete cascade,
    mailbox_id            uuid        not null
                              references mailbox (id) on delete cascade,
    -- The raw name is the wire form (modified UTF-7); folder_name is the
    -- decoded UTF-8 for display. Uniqueness is on the wire form, because that
    -- is what SELECT takes.
    folder_raw_name       text        not null,
    folder_name           text        not null,
    role                  text        not null default 'other'
                              check (role in ('inbox','sent','junk','archive','drafts','trash','all','other')),
    special_use           text,       -- verbatim RFC 6154 attribute, e.g. '\Junk'
    role_source           text        not null default 'special_use'
                              check (role_source in ('special_use','name_heuristic','operator')),
    selectable            boolean     not null default true,
    subscribed            boolean     not null default true,

    -- ---- incremental fetch state --------------------------------------------
    -- UIDVALIDITY is a 32-bit unsigned; MODSEQ is a 63-bit unsigned. bigint
    -- holds both. uid_validity is NOT NULL because a folder we have never
    -- SELECTed has no row yet.
    uid_validity          bigint      not null
                              check (uid_validity between 0 and 4294967295),
    uid_next              bigint      check (uid_next is null or uid_next between 1 and 4294967296),
    last_seen_uid         bigint      not null default 0
                              check (last_seen_uid between 0 and 4294967295),
    highest_modseq        bigint      check (highest_modseq is null or highest_modseq >= 0),
    condstore_enabled     boolean     not null default false,
    exists_count          integer     check (exists_count is null or exists_count >= 0),
    unseen_count          integer     check (unseen_count is null or unseen_count >= 0),

    -- ---- UIDVALIDITY change handling ----------------------------------------
    -- On a change, every stored UID for this folder is meaningless. The correct
    -- response is to reset the cursor and do a BOUNDED backfill, not to fetch
    -- the whole folder (design-backend §10.2). `resync_generation` increments on
    -- every change and is stamped onto every message row we ingest, so a stale
    -- (uid_validity, uid) pair elsewhere in the database is detectable rather
    -- than silently wrong. `uid_validity_previous` is kept so the operator can
    -- see that a server-side rebuild happened rather than a bug.
    resync_generation     integer     not null default 0 check (resync_generation >= 0),
    uid_validity_previous bigint,
    uid_validity_changed_at timestamptz,
    uid_validity_change_count integer not null default 0 check (uid_validity_change_count >= 0),
    -- The bound. Default 30 days back from the moment of the change; messages
    -- older than this are already ingested and keyed by Message-ID, so they are
    -- never re-fetched.
    backfill_from         timestamptz,
    backfill_cursor_uid   bigint,
    backfill_complete     boolean     not null default false,

    sync_state            text        not null default 'never_synced'
                              check (sync_state in ('never_synced','backfilling','incremental','paused','error')),
    idle_supported        boolean,
    idle_holder           uuid,        -- worker instance holding the IDLE connection
    idle_lease_expires_at timestamptz,
    last_sync_at          timestamptz,
    last_full_sync_at     timestamptz,
    next_sync_at          timestamptz not null default now(),
    consecutive_errors    integer     not null default 0 check (consecutive_errors >= 0),
    last_error            jsonb,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),

    constraint mailbox_folder_backfill_bounds check (
        sync_state <> 'backfilling' or backfill_from is not null
    ),
    constraint mailbox_folder_uidvalidity_history check (
        (uid_validity_previous is null) = (uid_validity_changed_at is null)
    ),
    constraint mailbox_folder_idle_lease_pair check (
        (idle_holder is null) = (idle_lease_expires_at is null)
    )
);

create unique index mailbox_folder_uk
    on mailbox_folder (mailbox_id, folder_raw_name);

-- One folder per structural role. A second '\Sent' would silently split reply
-- detection across two cursors.
create unique index mailbox_folder_role_uk
    on mailbox_folder (mailbox_id, role)
    where role in ('inbox','sent','junk','archive','trash');

-- The sync scheduler's only query.
create index mailbox_folder_due_idx
    on mailbox_folder (next_sync_at)
    where sync_state in ('never_synced','backfilling','incremental');

-- The IDLE supervisor's connection ceiling: count and reclaim expired leases.
create index mailbox_folder_idle_lease_idx
    on mailbox_folder (idle_lease_expires_at)
    where idle_holder is not null;

create index mailbox_folder_workspace_idx
    on mailbox_folder (workspace_id, mailbox_id);

create index mailbox_folder_errored_idx
    on mailbox_folder (workspace_id, last_sync_at desc)
    where sync_state = 'error';

comment on column mailbox_folder.resync_generation is
    'Incremented whenever UIDVALIDITY changes. Stamped onto every ingested message so a stale (uid_validity, uid) reference is detectable. Never reset.';

comment on column mailbox_folder.backfill_from is
    'Lower bound of the re-fetch window after a UIDVALIDITY change. Bounded (default 30 days) because an unbounded refetch on a large mailbox is a multi-hour stall that looks like a hang.';

-- The transition itself is recorded so an operator can see that the server
-- rebuilt the folder rather than that we lost data.
create table mailbox_folder_uid_reset (
    id                 uuid        primary key,
    workspace_id       uuid        not null
                           references workspace (id) on delete cascade,
    mailbox_folder_id  uuid        not null
                           references mailbox_folder (id) on delete cascade,
    old_uid_validity   bigint      not null,
    new_uid_validity   bigint      not null,
    old_last_seen_uid  bigint      not null,
    resync_generation  integer     not null,
    backfill_from      timestamptz not null,
    backfill_finished_at timestamptz,
    messages_refetched integer     not null default 0 check (messages_refetched >= 0),
    messages_skipped_by_message_id integer not null default 0 check (messages_skipped_by_message_id >= 0),
    detected_at        timestamptz not null default now(),

    constraint uid_reset_actually_changed check (old_uid_validity <> new_uid_validity)
);

create index mailbox_folder_uid_reset_idx
    on mailbox_folder_uid_reset (mailbox_folder_id, detected_at desc);
