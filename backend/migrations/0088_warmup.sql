-- ---------------------------------------------------------------------------
-- 0088_warmup.sql
-- ---------------------------------------------------------------------------

-- --- pools ------------------------------------------------------------------
-- SPEC §7.19: scope is 'workspace' or 'instance'. The private (workspace) pool
-- is the default and is free. No cross-instance network exists.
--
-- `workspace_id` is NOT NULL even for an instance-scoped pool: it names the
-- owning workspace, which keeps the RLS predicate non-nullable and keeps the
-- CI coverage check honest. Instance scope is expressed by the `scope` column
-- plus one deliberate read-side policy widening in 0089.

create table warmup_pool (
    id            uuid        primary key,
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    name          text        not null check (length(name) between 1 and 80),
    scope         text        not null default 'workspace'
                      check (scope in ('workspace','instance')),
    description   text,
    is_default    boolean     not null default false,
    -- Volume is capped rather than faked when the pool is too small.
    min_participants_for_full_volume integer not null default 8
                      check (min_participants_for_full_volume >= 2),
    created_by    uuid        references app_user (id) on delete set null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    archived_at   timestamptz
);

create unique index warmup_pool_name_uk
    on warmup_pool (workspace_id, lower(name))
    where archived_at is null;

create unique index warmup_pool_default_uk
    on warmup_pool (workspace_id)
    where is_default and archived_at is null;

create index warmup_pool_scope_idx
    on warmup_pool (scope)
    where archived_at is null and scope = 'instance';

create table warmup_pool_member (
    id             uuid        primary key,
    -- The MEMBER's workspace, which may differ from the pool owner's when the
    -- pool is instance-scoped. RLS scopes on this column.
    workspace_id   uuid        not null references workspace (id) on delete cascade,
    pool_id        uuid        not null references warmup_pool (id) on delete cascade,
    mailbox_id     uuid        not null references mailbox (id) on delete cascade,
    -- Membership is opt-in per mailbox and revocable, and defaults to off for
    -- mailboxes marked client-owned in an agency workspace.
    state          text        not null default 'active'
                       check (state in ('active','paused','left')),
    -- A mailbox that receives far more than it sends is not symmetric traffic.
    receive_cap_per_day integer not null default 0 check (receive_cap_per_day >= 0),
    received_today integer     not null default 0 check (received_today >= 0),
    esp            text,
    sending_domain text,
    opt_in_by      uuid        references app_user (id) on delete set null,
    joined_at      timestamptz not null default now(),
    left_at        timestamptz,

    constraint warmup_pool_member_left_pair check ((state = 'left') = (left_at is not null))
);

create unique index warmup_pool_member_uk
    on warmup_pool_member (pool_id, mailbox_id)
    where left_at is null;

create index warmup_pool_member_pool_idx
    on warmup_pool_member (pool_id, state)
    where left_at is null;

create index warmup_pool_member_mailbox_idx
    on warmup_pool_member (mailbox_id)
    where left_at is null;

-- Pool composition widget: N mailboxes · M providers · K domains, with the
-- concentration warning. This index answers all three.
create index warmup_pool_member_composition_idx
    on warmup_pool_member (pool_id, esp, sending_domain)
    where left_at is null and state = 'active';

-- --- per-mailbox warmup settings -------------------------------------------

create table warmup_setting (
    mailbox_id             uuid        primary key references mailbox (id) on delete cascade,
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    pool_id                uuid        references warmup_pool (id) on delete set null,
    enabled                boolean     not null default false,
    -- Ramp. Generated from a curve, not tabulated:
    --   v = min(max, v * growth + step), starting at `ramp_start`.
    ramp_start             integer     not null default 2   check (ramp_start between 0 and 200),
    ramp_growth            numeric(4,2) not null default 1.15 check (ramp_growth between 1.00 and 3.00),
    increase_by_day        integer     not null default 1   check (increase_by_day between 0 and 10),
    daily_limit            integer     not null default 10  check (daily_limit between 1 and 200),
    plateau_from_day       integer     not null default 18  check (plateau_from_day >= 1),
    disable_slow_warmup    boolean     not null default false,
    -- Engagement emulation. Every one of these is a percentage of pool traffic.
    reply_rate_pct         smallint    not null default 30  check (reply_rate_pct between 0 and 45),
    open_rate_pct          smallint    not null default 100 check (open_rate_pct between 0 and 100),
    spam_protection_pct    smallint    not null default 100 check (spam_protection_pct between 0 and 100),
    mark_important_pct     smallint    not null default 20  check (mark_important_pct between 0 and 100),
    read_emulation         boolean     not null default true,
    -- Calendar behaviour. Zero weekend traffic is itself a machine signature.
    weekdays_only          boolean     not null default false,
    weekend_damping_pct    smallint    not null default 30  check (weekend_damping_pct between 0 and 100),
    holiday_damping_pct    smallint    not null default 20  check (holiday_damping_pct between 0 and 100),
    holiday_calendar       text,       -- IANA region key; null = no holiday damping
    -- Pairing.
    pair_cooldown_days     smallint    not null default 5   check (pair_cooldown_days between 0 and 60),
    receive_cap_multiplier numeric(3,1) not null default 2.0 check (receive_cap_multiplier between 1.0 and 5.0),
    -- Include the mailbox's tracking domain inside warmup mail so the hostname
    -- gains reputation. Requires an active tracking domain.
    warm_tracking_domain   boolean     not null default false,
    steady_state_floor     integer     not null default 8   check (steady_state_floor >= 0),
    steady_state_share     numeric(4,3) not null default 0.150
                               check (steady_state_share between 0 and 1),
    steady_state_ceiling   integer     not null default 40  check (steady_state_ceiling >= 0),
    auto_disabled_at       timestamptz,
    auto_disabled_reason   text,
    started_at             timestamptz,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),

    constraint warmup_setting_enabled_needs_pool check (not enabled or pool_id is not null),
    constraint warmup_setting_auto_disable_pair check (
        (auto_disabled_at is null) = (auto_disabled_reason is null)
    ),
    constraint warmup_setting_ceiling_ge_start check (daily_limit >= ramp_start)
);

create index warmup_setting_pool_idx
    on warmup_setting (pool_id)
    where enabled;

create index warmup_setting_workspace_idx
    on warmup_setting (workspace_id, enabled);

-- --- filter tags ------------------------------------------------------------
-- Regenerating a tag must not orphan mail already in flight, so tags are
-- versioned with an effective window rather than overwritten.

create table warmup_filter_tag (
    id             uuid        primary key,
    workspace_id   uuid        not null references workspace (id) on delete cascade,
    mailbox_id     uuid        not null references mailbox (id) on delete cascade,
    tag            text        not null check (tag ~ '^[A-Za-z0-9]{6,16}$'),
    effective_from timestamptz not null default now(),
    effective_to   timestamptz,
    is_current     boolean     not null default true,
    regenerated_by uuid        references app_user (id) on delete set null,
    created_at     timestamptz not null default now(),

    constraint warmup_filter_tag_window check (
        effective_to is null or effective_to > effective_from
    ),
    constraint warmup_filter_tag_current_open check (
        (is_current) = (effective_to is null)
    )
);

create unique index warmup_filter_tag_current_uk
    on warmup_filter_tag (mailbox_id)
    where is_current;

create unique index warmup_filter_tag_value_uk
    on warmup_filter_tag (workspace_id, tag);

create index warmup_filter_tag_lookup_idx
    on warmup_filter_tag (tag);

-- Instance catalogue of provider filter recipes, versioned so a provider UI
-- change is a data update rather than a release.
create table warmup_filter_recipe (
    id            uuid        primary key,
    provider      text        not null
                      check (provider in ('gmail','google_workspace','outlook','microsoft_365','generic_imap','apple','zoho')),
    version       integer     not null default 1 check (version >= 1),
    title         text        not null,
    -- Ordered steps, each {n, text, screenshot_hint?, note?}.
    steps         jsonb       not null,
    -- The rule the operator will actually create, rendered with the mailbox's
    -- current tag substituted at read time.
    filter_query  text        not null,
    target_folder text        not null default 'OutheyWarmup',
    caveat        text,
    active        boolean     not null default true,
    created_at    timestamptz not null default now()
);

create unique index warmup_filter_recipe_uk
    on warmup_filter_recipe (provider, version);

insert into warmup_filter_recipe (id, provider, version, title, steps, filter_query, target_folder, caveat) values
 ('01920000-0000-7000-8000-000000000001'::uuid, 'gmail', 1, 'Route warmup mail out of the Gmail inbox',
  '[{"n":1,"text":"Open Gmail, click the search options chevron in the search bar."},
    {"n":2,"text":"In \"Has the words\", paste the filter query below."},
    {"n":3,"text":"Click \"Create filter\"."},
    {"n":4,"text":"Tick \"Skip the Inbox\", \"Apply the label\" and choose or create the label named below."},
    {"n":5,"text":"Do NOT tick \"Never send it to Spam\" — that would hide the spam placement this product measures."},
    {"n":6,"text":"Click \"Create filter\"."}]'::jsonb,
  '{tag}', 'OutheyWarmup',
  'Leave spam filtering alone. Warmup measures where mail lands; a never-send-to-spam rule would make that measurement meaningless.'),
 ('01920000-0000-7000-8000-000000000002'::uuid, 'outlook', 1, 'Route warmup mail out of the Outlook inbox',
  '[{"n":1,"text":"Open Outlook on the web, go to Settings, then Mail, then Rules."},
    {"n":2,"text":"Click \"Add new rule\" and name it Outhey warmup."},
    {"n":3,"text":"Condition: \"Message body includes\" and paste the tag below."},
    {"n":4,"text":"Action: \"Move to\" and choose or create the folder named below."},
    {"n":5,"text":"Leave \"Stop processing more rules\" unticked so junk handling still applies."},
    {"n":6,"text":"Save."}]'::jsonb,
  '{tag}', 'OutheyWarmup',
  'Outlook rules do not run on mail already filed as Junk. That is intentional: the spam placement signal depends on it.'),
 ('01920000-0000-7000-8000-000000000003'::uuid, 'generic_imap', 1, 'Route warmup mail with a server-side sieve rule',
  '[{"n":1,"text":"Open your mail host''s filter or Sieve editor."},
    {"n":2,"text":"Create a rule matching the header X-TP-Warm against the tag below."},
    {"n":3,"text":"File matches into the folder named below."},
    {"n":4,"text":"Do not add a \"mark as read\" action; the warmup engine performs read emulation itself."}]'::jsonb,
  '{tag}', 'OutheyWarmup', null);

-- --- pairings ---------------------------------------------------------------
-- Never pair two mailboxes on the same sending domain; cooldown between repeat
-- pairs; ESP-stratified so the mix is not all-Gmail.

create table warmup_pairing (
    id                     uuid        primary key,
    -- Sender's workspace. Canonical for repository scoping and the CI check.
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    -- Recipient's workspace. Equal to workspace_id for a private pool; may
    -- differ inside an instance-scoped pool, which is why the read policy in
    -- 0089 permits either side.
    recipient_workspace_id uuid        not null references workspace (id) on delete cascade,
    pool_id                uuid        not null references warmup_pool (id) on delete cascade,
    sender_mailbox_id      uuid        not null references mailbox (id) on delete cascade,
    recipient_mailbox_id   uuid        not null references mailbox (id) on delete cascade,
    paired_on              date        not null,
    planned_count          smallint    not null default 1 check (planned_count between 1 and 20),
    sent_count             smallint    not null default 0 check (sent_count >= 0),
    sender_esp             text,
    recipient_esp          text,
    sender_domain          text        not null,
    recipient_domain       text        not null,
    pair_count_to_date     integer     not null default 0 check (pair_count_to_date >= 0),
    created_at             timestamptz not null default now(),

    constraint warmup_pairing_not_self check (sender_mailbox_id <> recipient_mailbox_id),
    -- Self-domain traffic teaches a provider nothing about external reputation.
    constraint warmup_pairing_cross_domain check (sender_domain <> recipient_domain)
);

create unique index warmup_pairing_uk
    on warmup_pairing (pool_id, sender_mailbox_id, recipient_mailbox_id, paired_on);

-- The cooldown lookup: "have these two paired within cfg.cooldown_days?"
create index warmup_pairing_cooldown_idx
    on warmup_pairing (sender_mailbox_id, recipient_mailbox_id, paired_on desc);

-- "Distinct partner domains engaged in the last 7 days" (readiness gate).
create index warmup_pairing_partner_domains_idx
    on warmup_pairing (sender_mailbox_id, paired_on desc, recipient_domain);

create index warmup_pairing_recipient_idx
    on warmup_pairing (recipient_mailbox_id, paired_on desc);

create index warmup_pairing_recipient_ws_idx
    on warmup_pairing (recipient_workspace_id, paired_on desc);

-- --- warmup messages --------------------------------------------------------
-- The highest-volume table in this slice. RANGE-partitioned monthly on
-- sent_at: see §12 for the arithmetic and the retention story.

create table warmup_message (
    id                     uuid        not null,
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    recipient_workspace_id uuid        not null references workspace (id) on delete cascade,
    pool_id                uuid        not null references warmup_pool (id) on delete cascade,
    pairing_id             uuid,
    sender_mailbox_id      uuid        not null references mailbox (id) on delete cascade,
    recipient_mailbox_id   uuid        not null references mailbox (id) on delete cascade,
    -- Thread simulation. thread_root_id is this row's id for a first message.
    thread_root_id         uuid        not null,
    in_reply_to_id         uuid,
    depth                  smallint    not null default 1 check (depth between 1 and 8),
    -- Our own Message-ID, always generated by us.
    message_id             text        not null,
    parent_message_id      text,
    filter_tag             text        not null,
    -- X-TP-Warm HMAC. Recognises our own traffic without content matching.
    -- Never signed into DKIM h=, never present on campaign mail.
    warm_header_hmac       text        not null,
    subject_template_key   text,
    body_template_key      text,
    carries_tracking_domain boolean    not null default false,
    tracking_domain_id     uuid        references tracking_domain (id) on delete set null,

    sent_at                timestamptz not null,
    send_status            text        not null default 'sent'
                               check (send_status in ('sent','failed','skipped')),
    send_error             jsonb,

    -- Observed placement, from the receiver side's own IMAP/API connection.
    placement              text        not null default 'pending'
                               check (placement in ('pending','inbox','spam','promotions','updates','social','other_folder','undelivered')),
    placement_at           timestamptz,
    placement_folder       text,
    probe_attempts         smallint    not null default 0 check (probe_attempts >= 0),
    next_probe_at          timestamptz,

    rescued                boolean     not null default false,
    rescued_at             timestamptz,
    marked_read_at         timestamptz,
    marked_important_at    timestamptz,
    added_to_contacts_at   timestamptz,
    replied_at             timestamptz,
    reply_message_id       uuid,
    -- Receiver-side Authentication-Results, which is a real external verdict
    -- whenever sender and recipient are on different providers.
    authentication_results text,

    primary key (id, sent_at),

    constraint warmup_message_not_self check (sender_mailbox_id <> recipient_mailbox_id),
    constraint warmup_message_placement_time check (
        (placement = 'pending') = (placement_at is null)
    ),
    constraint warmup_message_rescue_pair check ((rescued) = (rescued_at is not null)),
    constraint warmup_message_rescue_needs_spam check (
        not rescued or placement in ('spam','promotions','updates','social','other_folder')
    ),
    constraint warmup_message_reply_depth check (
        (in_reply_to_id is null) = (depth = 1)
    )
) partition by range (sent_at);

create unique index warmup_message_message_id_uk
    on warmup_message (message_id, sent_at);

-- The rescue poller: "which delivered messages still need a placement probe?"
-- Partial and narrow, so it stays hot regardless of table size.
create index warmup_message_probe_due_idx
    on warmup_message (next_probe_at, recipient_mailbox_id)
    where placement = 'pending' and send_status = 'sent';

-- Warmup analytics, per mailbox per day.
create index warmup_message_sender_idx
    on warmup_message (sender_mailbox_id, sent_at desc);

create index warmup_message_recipient_idx
    on warmup_message (recipient_mailbox_id, sent_at desc);

-- Placement ratio over the trailing 7 days, the warmup_inbox_placement_rate
-- signal's evidence query.
create index warmup_message_placement_idx
    on warmup_message (sender_mailbox_id, placement, sent_at desc)
    where send_status = 'sent';

create index warmup_message_pairing_idx
    on warmup_message (pairing_id, sent_at desc);

create index warmup_message_workspace_idx
    on warmup_message (workspace_id, sent_at desc);

create index warmup_message_recipient_ws_idx
    on warmup_message (recipient_workspace_id, sent_at desc);

create index warmup_message_thread_idx
    on warmup_message (thread_root_id, sent_at);

comment on table warmup_message is
    'Warmup traffic. MUST be excluded from every campaign statistic, every analytics rollup and the unified inbox: a warmup reply appearing in the operator''s reply queue is a defect. Nothing here references thread or message.';

-- Monthly partitions. The maintenance job in WP-03 extends the range; this
-- function is what it calls, and the migration primes twelve months so a fresh
-- install never hits the default partition.
create or replace function tp_warmup_message_ensure_partition(p_month date)
    returns text
    language plpgsql
as $$
declare
    start_at date := date_trunc('month', p_month)::date;
    end_at   date := (date_trunc('month', p_month) + interval '1 month')::date;
    part     text := format('warmup_message_p%s', to_char(start_at, 'YYYYMM'));
begin
    if to_regclass(part) is null then
        execute format(
            'create table %I partition of warmup_message for values from (%L) to (%L)',
            part, start_at, end_at);
        -- Storage parameters cannot be set on a partitioned parent, so every
        -- partition carries them. fillfactor < 100 because placement, rescue
        -- and reply fields are all updated after insert; HOT updates then
        -- leave the eight indexes alone.
        execute format(
            'alter table %I set (fillfactor = 85,
                                 autovacuum_vacuum_scale_factor  = 0.02,
                                 autovacuum_analyze_scale_factor = 0.02)', part);
        -- RLS on the parent covers access through the parent, which is the only
        -- path the application uses. Enabling and forcing it on the partition
        -- too, with no policy of its own, means a query aimed straight at a
        -- partition returns zero rows rather than everything.
        execute format('alter table %I enable row level security', part);
        execute format('alter table %I force row level security', part);
    end if;
    return part;
end;
$$;

create table warmup_message_default partition of warmup_message default;
alter table warmup_message_default set (fillfactor = 85);
alter table warmup_message_default enable row level security;
alter table warmup_message_default force row level security;

do $$
declare
    m int;
begin
    for m in 0..11 loop
        perform tp_warmup_message_ensure_partition(
            (date_trunc('month', now()) + make_interval(months => m))::date);
    end loop;
end;
$$;

-- --- spam rescue actions ----------------------------------------------------
-- Every action attempted on a received warmup message, with the server's own
-- answer. This is the audit trail behind the spam_protection_pct setting.

create table warmup_rescue_action (
    id                       uuid        primary key,
    workspace_id             uuid        not null references workspace (id) on delete cascade,
    warmup_message_id        uuid        not null,
    warmup_message_sent_at   timestamptz not null,
    recipient_mailbox_id     uuid        not null references mailbox (id) on delete cascade,
    attempt_no               smallint    not null check (attempt_no between 1 and 12),
    action                   text        not null
                                 check (action in ('locate','move_to_inbox','mark_not_spam','mark_read',
                                                   'mark_important','add_to_contacts','move_to_primary','reply')),
    method                   text        not null
                                 check (method in ('gmail_api','graph_api','imap_move','imap_copy_expunge','imap_store','smtp')),
    found_in_folder          text,
    ok                       boolean     not null,
    server_response          text,       -- verbatim
    error                    text,
    latency_ms               integer     check (latency_ms is null or latency_ms >= 0),
    attempted_at             timestamptz not null default now(),

    -- MERGE FIX: no FK into a partitioned, retention-dropped table. A rescue
    -- action is evidence and legitimately outlives the warmup message it acted
    -- on; the (id, sent_at) pair is still the lookup key and is indexed below.
    constraint warmup_rescue_message_pair
        check ((warmup_message_id is null) = (warmup_message_sent_at is null))
);

create index warmup_rescue_action_message_idx
    on warmup_rescue_action (warmup_message_id, warmup_message_sent_at, attempt_no);

create index warmup_rescue_action_mailbox_idx
    on warmup_rescue_action (recipient_mailbox_id, attempted_at desc);

create index warmup_rescue_action_failed_idx
    on warmup_rescue_action (workspace_id, action, attempted_at desc)
    where not ok;

-- --- daily rollup -----------------------------------------------------------
-- warmup_analytics reads this, never warmup_message. Recomputed by a nightly
-- job and incrementally on placement resolution.

create table warmup_daily_stat (
    workspace_id           uuid        not null references workspace (id) on delete cascade,
    mailbox_id             uuid        not null references mailbox (id) on delete cascade,
    on_date                date        not null,
    pool_id                uuid        references warmup_pool (id) on delete set null,
    sent                   integer     not null default 0 check (sent >= 0),
    received               integer     not null default 0 check (received >= 0),
    replied                integer     not null default 0 check (replied >= 0),
    landed_inbox           integer     not null default 0 check (landed_inbox >= 0),
    landed_spam            integer     not null default 0 check (landed_spam >= 0),
    landed_promotions      integer     not null default 0 check (landed_promotions >= 0),
    landed_other           integer     not null default 0 check (landed_other >= 0),
    rescued_from_spam      integer     not null default 0 check (rescued_from_spam >= 0),
    not_found              integer     not null default 0 check (not_found >= 0),
    still_pending          integer     not null default 0 check (still_pending >= 0),
    -- Denominator is resolved placements only. NULL rather than 0 when nothing
    -- has resolved: an unmeasured ratio is never rendered as a number.
    placement_ratio        numeric(5,4)
                               generated always as (
                                   case
                                     when (landed_inbox + landed_spam + landed_promotions + landed_other + not_found) = 0
                                       then null
                                     else round(
                                       landed_inbox::numeric
                                       / (landed_inbox + landed_spam + landed_promotions + landed_other + not_found),
                                       4)
                                   end
                               ) stored,
    -- Pool composition at computation time, so the honesty caveat can state the
    -- pool this number was measured against rather than today's pool.
    pool_participant_count integer     not null default 0 check (pool_participant_count >= 0),
    pool_provider_count    integer     not null default 0 check (pool_provider_count >= 0),
    pool_domain_count      integer     not null default 0 check (pool_domain_count >= 0),
    volume_capped_by       text
                               check (volume_capped_by is null or volume_capped_by in
                                      ('pool_size','ramp','receive_caps','weekend','holiday','operator')),
    computed_at            timestamptz not null default now(),

    primary key (mailbox_id, on_date)
);

create index warmup_daily_stat_workspace_idx
    on warmup_daily_stat (workspace_id, on_date desc);

create index warmup_daily_stat_pool_idx
    on warmup_daily_stat (pool_id, on_date desc);

alter table warmup_message
    add constraint warmup_message_pairing_fk
    foreign key (pairing_id) references warmup_pairing (id) on delete set null;


-- MERGE FIX: slice 20 seeded 12 months of `warmup_message` partitions through its
-- own helper and left the runway to a function nothing scheduled. Registered so
-- the same tick that maintains every other partitioned table maintains this one.
-- The helper survives for the manual case; both produce the same `_pYYYYMM` name,
-- so they cannot collide.
insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals,
     reloptions, notes)
values
    ('warmup_message', 'sent_at', 'timestamptz', 'month', 3, 13,
     'fillfactor = 85, autovacuum_vacuum_scale_factor = 0.02, '
     'autovacuum_analyze_scale_factor = 0.02',
     'Placement, rescue and reply fields are updated after insert, so fillfactor '
     'leaves room for HOT updates against eight indexes.');

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('warmup_filter_recipe',
     'Seeded per-provider filter recipes, identical for every tenant.');
