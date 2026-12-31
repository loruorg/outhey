-- SPEC.md §3.3, verbatim and complete.
create type scheduled_send_status as enum (
    'planned', 'claimed', 'sending', 'sent', 'deferred',
    'failed', 'skipped', 'cancelled', 'indeterminate'
);

create type bounce_class as enum (
    'hard', 'soft', 'policy', 'reputation', 'content', 'unknown'
);

create type classification_outcome as enum ('labelled', 'abstained', 'overridden');

create type message_direction as enum ('inbound', 'outbound');

create table scheduled_send (
    id                   uuid        primary key,
    workspace_id         uuid        not null,

    -- What kind of transmission this is. Only 'campaign_step' participates in the plan-level
    -- uniqueness rule below; a human reply to a thread is not a campaign step and must never
    -- be deduplicated against one.
    kind                 text        not null
        check (kind in ('campaign_step','reply','forward','manual','agent_reply','test','warmup')),

    campaign_id          uuid,
    lead_id              uuid,
    step_index           int         check (step_index is null or step_index >= 0),
    variant_id           uuid,
    thread_id            uuid,
    mailbox_id           uuid        not null,
    mailbox_alias_id     uuid,

    priority             smallint    not null default 100
        check (priority between 0 and 1000),
    scheduled_for        timestamptz not null,

    status               scheduled_send_status not null default 'planned',

    -- ── the claim ────────────────────────────────────────────────────────────
    -- claim_token is the fencing token. It is regenerated on every successful CAS and every
    -- later write that reports an outcome must carry it: a worker whose lease was stolen holds
    -- a stale token and its UPDATE matches zero rows instead of overwriting the live attempt.
    claim_token          uuid,
    -- Monotonic fence. Never decreases, never resets, survives every requeue. A message bearing
    -- fence N can never be attributed to fence N+1's attempt.
    claim_epoch          bigint      not null default 0 check (claim_epoch >= 0),
    claimed_by           uuid,                       -- worker instance id
    claimed_at           timestamptz,
    lease_expires_at     timestamptz,

    attempt_no           int         not null default 0 check (attempt_no >= 0),
    max_attempts         int         not null default 3 check (max_attempts between 1 and 10),

    -- Every Message-ID this row has ever put — or possibly put — on the wire. Append-only,
    -- one element appended inside the CAS, so it is a superset of what was actually sent.
    -- This is what the Sent-folder probe searches (design-backend §9.5).
    message_ids          text[]      not null default '{}',

    sending_started_at   timestamptz,
    sent_at              timestamptz,
    message_id           uuid,                       -- the stored outbound `message` row, on success

    last_smtp_code       int         check (last_smtp_code is null or last_smtp_code between 100 and 599),
    last_smtp_enhanced   text        check (last_smtp_enhanced is null
                                            or last_smtp_enhanced ~ '^[245]\.\d{1,3}\.\d{1,3}$'),
    last_smtp_response   text        check (last_smtp_response is null
                                            or length(last_smtp_response) <= 512),

    failure              jsonb,                      -- structured JobError, design-backend §13.4
    skip_reason          text        check (skip_reason is null or skip_reason in
                            ('suppressed','replied','campaign_paused','campaign_completed',
                             'lead_deleted','lead_unsubscribed','step_removed','verification_failed',
                             'bounced_domain','duplicate_person','frequency_capped','mailbox_removed',
                             'kill_switch')),
    defer_reason         text        check (defer_reason is null or defer_reason in
                            ('mailbox_unavailable','mailbox_daily_limit','campaign_daily_limit',
                             'workspace_daily_limit','send_window','provider_backoff','warmup_reserve',
                             'thread_continuity','out_of_office','domain_circuit_breaker','rate_gap')),
    deferred_until       timestamptz,
    defer_count          int         not null default 0 check (defer_count >= 0),

    -- How the terminal status was decided. 'worker' is the normal path; the rest are recoveries
    -- and must be visible, because a send resolved by a human is not the same fact as a send
    -- resolved by a 250 response.
    resolution_source    text        check (resolution_source is null or resolution_source in
                            ('worker','sent_folder_probe','reaper','operator_treat_as_sent',
                             'operator_resend','operator_cancel')),
    resolved_by_user_id  uuid,
    resolved_at          timestamptz,

    cancelled_at         timestamptz,
    cancelled_by_user_id uuid,

    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now(),

    constraint scheduled_send_campaign_shape check (
        kind <> 'campaign_step'
        or (campaign_id is not null and lead_id is not null and step_index is not null)),
    constraint scheduled_send_reply_shape check (
        kind not in ('reply','forward','agent_reply') or thread_id is not null),
    constraint scheduled_send_claim_shape check (
        status not in ('claimed','sending')
        or (claim_token is not null and claimed_by is not null and lease_expires_at is not null)),
    constraint scheduled_send_sent_shape check (
        status <> 'sent' or sent_at is not null),
    constraint scheduled_send_sending_shape check (
        status <> 'sending' or sending_started_at is not null),
    constraint scheduled_send_deferred_shape check (
        status <> 'deferred' or deferred_until is not null),
    constraint scheduled_send_attempts_shape check (
        coalesce(array_length(message_ids, 1), 0) <= attempt_no),
    constraint scheduled_send_resend_shape check (
        resolution_source <> 'operator_resend' or resolved_by_user_id is not null),

    constraint scheduled_send_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint scheduled_send_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete cascade,
    constraint scheduled_send_lead_fk
        foreign key (lead_id) references lead (id) on delete cascade,
    constraint scheduled_send_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete cascade,
    constraint scheduled_send_alias_fk
        foreign key (mailbox_alias_id) references mailbox_alias (id) on delete set null,
    constraint scheduled_send_variant_fk
        foreign key (variant_id) references sequence_variant (id) on delete set null,
    -- scheduled_send_thread_fk is added by 0120, once `thread` exists.
    constraint scheduled_send_resolver_fk
        foreign key (resolved_by_user_id) references app_user (id) on delete set null,
    constraint scheduled_send_canceller_fk
        foreign key (cancelled_by_user_id) references app_user (id) on delete set null
);

create trigger scheduled_send_touch
    before update on scheduled_send
    for each row execute function tp_touch_updated_at();

-- Stops a duplicate PLAN. Partial, so a reply and a campaign step never collide.
create unique index scheduled_send_plan_uidx
    on scheduled_send (campaign_id, lead_id, step_index)
    where kind = 'campaign_step';

-- The planner's due-set scan and the enqueue path. Partial: the live working set is one
-- planning horizon (default 6 h) regardless of how much history the table holds.
create index scheduled_send_due_idx
    on scheduled_send (scheduled_for, priority)
    where status = 'planned';

-- The reaper, twice, with different recovery rules (§A.4).
create index scheduled_send_claimed_idx
    on scheduled_send (lease_expires_at)
    where status = 'claimed';
create index scheduled_send_sending_idx
    on scheduled_send (sending_started_at)
    where status = 'sending';

-- The operator's "Unresolved sends" queue. Small, but must be instant and must never scan.
create index scheduled_send_indeterminate_idx
    on scheduled_send (workspace_id, sending_started_at desc)
    where status = 'indeterminate';

-- Deferred rows re-enter planning; the planner sweeps them by time.
create index scheduled_send_deferred_idx
    on scheduled_send (deferred_until)
    where status = 'deferred';

-- Campaign detail screens, mailbox activity ("GET /mailboxes/{id}/sends"), lead timeline.
create index scheduled_send_campaign_idx
    on scheduled_send (workspace_id, campaign_id, status, scheduled_for desc);
create index scheduled_send_mailbox_idx
    on scheduled_send (mailbox_id, scheduled_for desc);
create index scheduled_send_lead_idx
    on scheduled_send (workspace_id, lead_id, scheduled_for desc);
create index scheduled_send_thread_idx
    on scheduled_send (thread_id, scheduled_for)
    where thread_id is not null;

-- The probe needs "which row claims this Message-ID" when a DSN or a Sent-folder hit arrives.
create index scheduled_send_message_ids_idx
    on scheduled_send using gin (message_ids);

-- Highest-churn table in this slice after `message`: every row is updated 2–4 times in its life.
-- fillfactor keeps those updates HOT so the eight indexes above are not rewritten each time.
alter table scheduled_send set (
    fillfactor                      = 80,
    autovacuum_vacuum_scale_factor  = 0.02,
    autovacuum_analyze_scale_factor = 0.02,
    autovacuum_vacuum_cost_delay    = 0
);

create table scheduled_send_transition (
    from_status        scheduled_send_status not null,
    to_status          scheduled_send_status not null,
    -- true = the transition is only legal when a human authorised it on this row.
    requires_operator  boolean not null default false,
    note               text    not null,
    primary key (from_status, to_status)
);

insert into scheduled_send_transition (from_status, to_status, requires_operator, note) values
    ('planned','claimed',        false, 'the compare-and-swap; the only door into execution'),
    ('planned','deferred',       false, 'limit or window held the slot before any claim'),
    ('planned','skipped',        false, 'admission check failed at plan time'),
    ('planned','cancelled',      false, 'campaign, lead or step removed'),
    ('deferred','planned',       false, 'the planner re-slots a deferred row'),
    ('deferred','claimed',       false, 'the compare-and-swap, second door (design-backend §9.2)'),
    ('deferred','skipped',       false, 'suppression landed while deferred'),
    ('deferred','cancelled',     false, 'campaign, lead or step removed while deferred'),
    ('claimed','sending',        false, 'committed immediately before the first socket write'),
    ('claimed','planned',        false, 'reaper release: provably nothing on the wire'),
    ('claimed','deferred',       false, 'quota reservation refused inside the claim transaction'),
    ('claimed','skipped',        false, 'abort check failed inside the claim transaction'),
    ('claimed','failed',         false, 'render or validation failed before any connection'),
    ('claimed','cancelled',      false, 'kill switch cancelled a claimed but unstarted send'),
    ('sending','sent',           false, '2xx after the terminating dot'),
    ('sending','failed',         false, 'is_definitely_not_delivered() whitelist matched'),
    ('sending','indeterminate',  false, 'unknown outcome, or the worker vanished'),
    ('indeterminate','sent',     false, 'Sent-folder probe hit, or operator chose treat-as-sent'),
    ('indeterminate','failed',   false, 'probe proved absence after the probe window'),
    ('indeterminate','planned',  true,  'operator explicitly chose Re-send; a duplicate is possible'),
    ('failed','planned',         false, 'retryable failure below max_attempts, re-slotted'),
    ('failed','cancelled',       false, 'operator abandoned the step');

create or replace function scheduled_send_guard() returns trigger
language plpgsql as $$
declare
    t scheduled_send_transition%rowtype;
begin
    if new.status = old.status then
        -- No transition. Guard only the immutable facts.
        if old.status = 'sent' and (new.sent_at is distinct from old.sent_at
                                    or new.message_id is distinct from old.message_id) then
            raise exception 'scheduled_send %: sent facts are immutable', old.id
                using errcode = '23514';
        end if;
        if not (new.message_ids @> old.message_ids) then
            raise exception 'scheduled_send %: message_ids is append-only', old.id
                using errcode = '23514';
        end if;
        return new;
    end if;

    select * into t from scheduled_send_transition
     where from_status = old.status and to_status = new.status;

    if not found then
        raise exception 'scheduled_send %: illegal transition % -> %', old.id, old.status, new.status
            using errcode = '23514';
    end if;

    if t.requires_operator and (new.resolved_by_user_id is null
                                or new.resolution_source is distinct from 'operator_resend') then
        raise exception
            'scheduled_send %: % -> % requires an explicit operator decision on the row',
            old.id, old.status, new.status
            using errcode = '23514';
    end if;

    if not (new.message_ids @> old.message_ids) then
        raise exception 'scheduled_send %: message_ids is append-only', old.id
            using errcode = '23514';
    end if;

    -- Entering execution must rotate the fence. Two workers cannot hold one token.
    if new.status = 'claimed' and (new.claim_token is null
                                   or new.claim_token = old.claim_token
                                   or new.claim_epoch <= old.claim_epoch) then
        raise exception 'scheduled_send %: claim must rotate claim_token and advance claim_epoch',
            old.id using errcode = '23514';
    end if;

    -- Leaving execution must not rotate it: the outcome belongs to the attempt that ran.
    if old.status in ('claimed','sending') and new.status <> 'claimed'
       and new.claim_token is distinct from old.claim_token then
        raise exception 'scheduled_send %: outcome must be written under the holding token', old.id
            using errcode = '23514';
    end if;

    return new;
end;
$$;

create trigger scheduled_send_guard_trg
    before update of status, message_ids, claim_token, claim_epoch on scheduled_send
    for each row execute function scheduled_send_guard();

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('scheduled_send_transition',
     'Global, read-only state-machine rule set; the app role has SELECT only.');
