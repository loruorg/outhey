create table classification (
    id                   uuid        primary key,
    workspace_id         uuid        not null,
    thread_id            uuid        not null,
    message_id           uuid,                       -- the inbound message classified (no FK: §B.1)
    message_occurred_at  timestamptz,

    outcome              classification_outcome not null,
    label_id             uuid,                       -- null iff outcome = 'abstained'
    confidence           double precision check (confidence is null or confidence between 0 and 1),
    -- Half-open bands (design-ux-flows §2.9.7): high >= 0.85, medium [0.70, 0.85), low < 0.70.
    band                 text        check (band is null or band in ('high','medium','low')),

    -- Which stage produced this. Stage 0 is deterministic and always runs; stage 1 needs a model.
    stage                text        not null check (stage in ('deterministic','rule','model','human')),
    rule_id              uuid,

    -- The verbatim evidence span the model must return, verified server-side by substring match
    -- after whitespace normalisation. If the span is absent the result is discarded and the thread
    -- falls to Needs review — the cheapest available hallucination check.
    evidence_span        text,
    evidence_verified    boolean     not null default false,
    rationale            text,
    abstain_reason       text        check (abstain_reason is null or abstain_reason in
                             ('below_threshold','evidence_missing','ambiguous','tier_two_label',
                              'unsupported_language','model_error','llm_unconfigured')),

    model_provider       text,
    model_id             text,
    prompt_version       text,
    config_hash          text,                       -- workspace classification settings version
    tokens_in            int         check (tokens_in is null or tokens_in >= 0),
    tokens_out           int         check (tokens_out is null or tokens_out >= 0),
    cost_micros          bigint      check (cost_micros is null or cost_micros >= 0),
    latency_ms           int         check (latency_ms is null or latency_ms >= 0),

    superseded_at        timestamptz,
    superseded_by        uuid,
    created_at           timestamptz not null default now(),

    constraint classification_label_shape check (
        (outcome = 'abstained' and label_id is null and abstain_reason is not null)
        or (outcome <> 'abstained' and label_id is not null)),
    constraint classification_band_shape check (
        stage <> 'model' or (confidence is not null and band is not null)),
    constraint classification_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint classification_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint classification_label_fk
        foreign key (label_id) references lead_label (id) on delete set null,
    constraint classification_superseded_fk
        foreign key (superseded_by) references classification (id) on delete set null
);

-- Exactly one live classification per thread.
create unique index classification_current_uidx
    on classification (thread_id) where superseded_at is null;
create index classification_thread_history_idx on classification (thread_id, created_at desc);
-- Settings · Classification measures agreement per band on the operator's own corrections.
create index classification_band_idx
    on classification (workspace_id, band, created_at desc) where band is not null;
create index classification_abstain_idx
    on classification (workspace_id, created_at desc) where outcome = 'abstained';
create index classification_label_idx
    on classification (workspace_id, label_id, created_at desc) where label_id is not null;

create or replace function classification_tier_guard() returns trigger
language plpgsql as $$
declare
    lbl_tier smallint;
begin
    if new.label_id is null or new.stage in ('human','rule') then
        return new;
    end if;
    select tier into lbl_tier from lead_label where id = new.label_id;
    if lbl_tier = 2 then
        raise exception
            'classification %: stage % may not set tier-2 label %', new.id, new.stage, new.label_id
            using errcode = '23514';
    end if;
    return new;
end;
$$;

create trigger classification_tier_guard_trg
    before insert or update on classification
    for each row execute function classification_tier_guard();

create table classification_correction (
    id                   uuid        primary key,
    workspace_id         uuid        not null,
    thread_id            uuid        not null,
    classification_id    uuid,                       -- the row being overridden, if any
    from_label_id        uuid,
    to_label_id          uuid        not null,
    from_outcome         classification_outcome,
    corrected_by_user_id uuid,
    -- The phrase the operator (or the phrase-miner) identified as the trigger. Five corrections
    -- in 30 days sharing one trigger phrase propose a rule (§C.3).
    trigger_phrase       text,
    note                 text,
    -- Correction becomes an exemplar for few-shot selection. When no embedding provider is
    -- configured the degraded path is recency + class balance capped at 40 (design-ux-flows §2.9.7).
    is_exemplar          boolean     not null default true,
    exemplar_strategy    text        check (exemplar_strategy is null or exemplar_strategy in
                             ('embedding','recency_class_balance')),
    proposed_rule_id     uuid,
    created_at           timestamptz not null default now(),

    constraint classification_correction_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint classification_correction_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint classification_correction_classification_fk
        foreign key (classification_id) references classification (id) on delete set null,
    constraint classification_correction_from_label_fk
        foreign key (from_label_id) references lead_label (id) on delete set null,
    constraint classification_correction_to_label_fk
        foreign key (to_label_id) references lead_label (id) on delete cascade,
    constraint classification_correction_user_fk
        foreign key (corrected_by_user_id) references app_user (id) on delete set null
);

create index classification_correction_ws_idx
    on classification_correction (workspace_id, created_at desc);
-- The rule proposer: >= 5 corrections in 30 days sharing a trigger phrase.
create index classification_correction_phrase_idx
    on classification_correction (workspace_id, lower(trigger_phrase), created_at desc)
    where trigger_phrase is not null;
create index classification_correction_exemplar_idx
    on classification_correction (workspace_id, to_label_id, created_at desc)
    where is_exemplar;
create index classification_correction_thread_idx
    on classification_correction (thread_id, created_at desc);

create table classification_rule (
    id                     uuid        primary key,
    workspace_id           uuid        not null,
    name                   text        not null check (length(name) between 1 and 160),
    enabled                boolean     not null default true,
    priority               int         not null default 100,      -- lower wins
    match_kind             text        not null check (match_kind in
                               ('phrase','regex','header','sender_domain','sender_address','subject')),
    pattern                text        not null check (length(pattern) between 1 and 2000),
    case_sensitive         boolean     not null default false,
    applies_to             text        not null default 'inbound'
        check (applies_to in ('inbound','thread_subject','first_inbound')),
    label_id               uuid,
    action                 text        not null default 'set_label' check (action in
                               ('set_label','abstain','suppress_from_needs_you','stop_sequence',
                                'never_agent')),
    source                 text        not null default 'manual'
        check (source in ('manual','proposed_from_corrections','shipped_default')),
    proposed_from_count    int         not null default 0 check (proposed_from_count >= 0),
    proof_thread_count     int         not null default 0 check (proof_thread_count >= 0),
    accepted_by_user_id    uuid,
    accepted_at            timestamptz,
    last_matched_at        timestamptz,
    match_count            int         not null default 0 check (match_count >= 0),
    created_by_user_id     uuid,
    created_at             timestamptz not null default now(),
    updated_at             timestamptz not null default now(),

    constraint classification_rule_label_shape check (
        action <> 'set_label' or label_id is not null),
    constraint classification_rule_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint classification_rule_label_fk
        foreign key (label_id) references lead_label (id) on delete cascade,
    constraint classification_rule_creator_fk
        foreign key (created_by_user_id) references app_user (id) on delete set null,
    constraint classification_rule_accepter_fk
        foreign key (accepted_by_user_id) references app_user (id) on delete set null
);

create trigger classification_rule_touch before update on classification_rule
    for each row execute function tp_touch_updated_at();
create index classification_rule_active_idx
    on classification_rule (workspace_id, priority, id) where enabled;
create unique index classification_rule_name_uidx
    on classification_rule (workspace_id, lower(name));

alter table classification_correction
    add constraint classification_correction_rule_fk
    foreign key (proposed_rule_id) references classification_rule (id) on delete set null;
alter table classification
    add constraint classification_rule_fk
    foreign key (rule_id) references classification_rule (id) on delete set null;

create table out_of_office (
    id                     uuid        primary key,
    workspace_id           uuid        not null,
    thread_id              uuid        not null,
    message_id             uuid,                       -- the auto-reply itself (no FK: §B.1)
    message_occurred_at    timestamptz,
    lead_id                uuid,
    mailbox_id             uuid,
    campaign_id            uuid,

    detected_at            timestamptz not null default now(),
    -- The additive score from research-deliverability §7.4. >= 100 auto-responder,
    -- [60,100) likely auto-responder (do not advance the sequence, flag for review).
    score                  int         not null check (score >= 0),
    tier                   text        not null check (tier in ('certain','likely')),
    -- {"auto_submitted":"auto-replied","null_return_path":true,"subject_pattern":"en:out of office",
    --  "seconds_since_send":41,"body_date_range":true}
    signals                jsonb       not null default '{}'::jsonb,

    return_on              date,
    return_parsed_from     text        check (return_parsed_from is null or return_parsed_from in
                               ('body_range','body_single','subject','header')),
    no_return_date         boolean     not null default false,
    alternate_contact_email text,
    alternate_contact_name  text,
    alternate_contact_offered boolean  not null default false,   -- offered, never auto-added

    -- Loop protection: >= 3 auto-replies from one address in 24 h stops rescheduling.
    loop_count_24h         int         not null default 1 check (loop_count_24h >= 1),

    resolution             text        not null check (resolution in
                               ('rescheduled','default_deferred','needs_you','loop_suppressed',
                                'overridden_by_human')),
    -- The step that was moved, and where it actually landed after re-entering the normal
    -- per-mailbox daily budget and sending window — not a fixed instant, because OOO returns
    -- cluster on Mondays and would otherwise pile a burst onto one mailbox on one morning.
    rescheduled_send_id    uuid,
    resume_after           timestamptz,
    scheduled_landed_at    timestamptz,
    undone_at              timestamptz,
    undone_by_user_id      uuid,
    created_at             timestamptz not null default now(),

    constraint out_of_office_return_shape check (
        no_return_date = (return_on is null)),
    constraint out_of_office_workspace_fk
        foreign key (workspace_id) references workspace (id) on delete cascade,
    constraint out_of_office_thread_fk
        foreign key (thread_id) references thread (id) on delete cascade,
    constraint out_of_office_lead_fk
        foreign key (lead_id) references lead (id) on delete set null,
    constraint out_of_office_mailbox_fk
        foreign key (mailbox_id) references mailbox (id) on delete set null,
    constraint out_of_office_campaign_fk
        foreign key (campaign_id) references campaign (id) on delete set null,
    constraint out_of_office_send_fk
        foreign key (rescheduled_send_id) references scheduled_send (id) on delete set null,
    constraint out_of_office_undo_fk
        foreign key (undone_by_user_id) references app_user (id) on delete set null
);

create index out_of_office_lead_idx on out_of_office (workspace_id, lead_id, detected_at desc)
    where lead_id is not null;
create index out_of_office_return_idx on out_of_office (workspace_id, return_on)
    where return_on is not null and undone_at is null;
-- The loop-protection lookup: auto-replies from one address in the last 24 h.
create index out_of_office_thread_idx on out_of_office (thread_id, detected_at desc);
-- "no return date found" routes to Needs you and must be listable.
create index out_of_office_needs_you_idx on out_of_office (workspace_id, detected_at desc)
    where resolution = 'needs_you';
