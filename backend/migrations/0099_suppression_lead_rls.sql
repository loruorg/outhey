create table suppression_entry (
    id                uuid        not null,
    workspace_id      uuid        not null references workspace (id) on delete cascade,
    entry_type        text        not null,
    -- The normalised value: a normalised address, a lowercase registrable domain, or a company
    -- registrable domain. Null for a hash-only entry, which is how an agency carries a client
    -- do-not-contact list without ever receiving the addresses.
    value             text,
    -- sha256 of the normalised address. Always present for entry_type = 'email' and 'hash', and
    -- this is the column that survives lead erasure.
    value_sha256      bytea,
    include_subdomains boolean    not null default false,

    reason            text        not null,
    source            text,
    scope             text        not null default 'workspace',
    campaign_id       uuid,                                    -- cross-slice, see §14

    -- true for 'complaint' and 'unsubscribe'. DELETE on those returns 403; the recipient's
    -- decision is not the operator's to reverse.
    unsuppressible    boolean     not null default false,

    created_by_user_id uuid       references app_user (id) on delete set null,
    created_by_import_batch_id uuid references import_batch (id) on delete set null,
    -- The evidence: the bounce, message or thread that caused it.
    evidence_ref      text,
    created_at        timestamptz not null default now(),

    -- Unsuppression is a soft delete with a mandatory reason, so the removal is auditable and
    -- the entry is recoverable.
    removed_at        timestamptz,
    removed_by_user_id uuid       references app_user (id) on delete set null,
    removal_reason    text,

    constraint suppression_entry_pkey primary key (id),
    constraint suppression_entry_type_chk check (entry_type in ('email', 'domain', 'company', 'hash')),
    constraint suppression_entry_reason_chk check (reason in (
        'hard_bounce', 'complaint', 'unsubscribe', 'manual', 'role_address',
        'invalid_syntax', 'domain_suppressed', 'global_do_not_contact', 'hostile_reply'
    )),
    constraint suppression_entry_scope_chk check (scope in ('workspace', 'campaign')),
    constraint suppression_entry_campaign_pair_chk check ((scope = 'campaign') = (campaign_id is not null)),
    -- A hash-only entry has no plaintext; every other type must carry its value.
    constraint suppression_entry_value_chk check (
        (entry_type = 'hash' and value is null and value_sha256 is not null)
        or (entry_type = 'email' and value is not null and value_sha256 is not null)
        or (entry_type in ('domain', 'company') and value is not null)
    ),
    constraint suppression_entry_value_normalized_chk check (value is null or value = lower(value)),
    constraint suppression_entry_hash_len_chk check (value_sha256 is null or octet_length(value_sha256) = 32),
    constraint suppression_entry_subdomains_chk check (
        include_subdomains = false or entry_type in ('domain', 'company')
    ),
    -- The unsuppressible reasons, as a database rule rather than an API check.
    constraint suppression_entry_unsuppressible_chk check (
        unsuppressible = (reason in ('complaint', 'unsubscribe'))
    ),
    constraint suppression_entry_removal_chk check (
        (removed_at is null and removal_reason is null)
        or (removed_at is not null and removal_reason is not null and unsuppressible = false)
    )
);

-- One live entry per (workspace, type, value). A removed entry does not block re-adding.
create unique index suppression_entry_value_uidx
    on suppression_entry (workspace_id, entry_type, value)
    where removed_at is null and value is not null;
create unique index suppression_entry_hash_uidx
    on suppression_entry (workspace_id, value_sha256)
    where removed_at is null and entry_type = 'hash';

-- THE send-time check (F-238). Suppression is checked at enqueue and again at send, so this
-- lookup sits on the hot path of every transmission: hash equality, one index, no plaintext.
create index suppression_entry_lookup_idx
    on suppression_entry (workspace_id, value_sha256)
    where removed_at is null and value_sha256 is not null;
-- Domain and company matching, same hot path.
create index suppression_entry_domain_idx
    on suppression_entry (workspace_id, entry_type, value)
    where removed_at is null and entry_type in ('domain', 'company');
-- The list screen: filter by reason, scope, campaign; search by value.
create index suppression_entry_browse_idx
    on suppression_entry (workspace_id, reason, created_at desc, id desc)
    where removed_at is null;
create index suppression_entry_campaign_idx
    on suppression_entry (campaign_id, created_at desc)
    where campaign_id is not null and removed_at is null;
-- Substring search over suppression values on the settings screen.
create index suppression_entry_value_trgm
    on suppression_entry using gin (value gin_trgm_ops)
    where removed_at is null and value is not null;

alter table lead
    add constraint lead_suppression_entry_fkey
    foreign key (suppression_entry_id) references suppression_entry (id) on delete set null;

create table instance_suppression_entry (
    id                 uuid        not null,
    entry_type         text        not null,
    value_sha256       bytea,
    domain             text,
    reason             text        not null,
    source             text,
    -- Which workspace's action created it, for audit only. No tenant data crosses.
    origin_workspace_id uuid       references workspace (id) on delete set null,
    created_by_user_id uuid        references app_user (id) on delete set null,
    created_at         timestamptz not null default now(),
    removed_at         timestamptz,
    removal_reason     text,
    constraint instance_suppression_entry_pkey primary key (id),
    constraint instance_suppression_entry_type_chk check (entry_type in ('hash', 'domain')),
    constraint instance_suppression_entry_reason_chk check (reason in (
        'complaint', 'unsubscribe', 'global_do_not_contact', 'manual'
    )),
    constraint instance_suppression_entry_value_chk check (
        (entry_type = 'hash' and value_sha256 is not null and domain is null)
        or (entry_type = 'domain' and domain is not null and value_sha256 is null)
    ),
    constraint instance_suppression_entry_hash_len_chk check (
        value_sha256 is null or octet_length(value_sha256) = 32
    ),
    constraint instance_suppression_entry_domain_norm_chk check (domain is null or domain = lower(domain))
);

create unique index instance_suppression_entry_hash_uidx
    on instance_suppression_entry (value_sha256)
    where removed_at is null and value_sha256 is not null;
create unique index instance_suppression_entry_domain_uidx
    on instance_suppression_entry (domain)
    where removed_at is null and domain is not null;

-- lead ---------------------------------------------------------------------
alter table lead enable row level security;
alter table lead force row level security;
create policy lead_tenant on lead
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table lead_tombstone enable row level security;
alter table lead_tombstone force row level security;
create policy lead_tombstone_tenant on lead_tombstone
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- lists, segments, selections ----------------------------------------------
alter table lead_list enable row level security;
alter table lead_list force row level security;
create policy lead_list_tenant on lead_list
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table lead_list_member enable row level security;
alter table lead_list_member force row level security;
create policy lead_list_member_tenant on lead_list_member
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table segment enable row level security;
alter table segment force row level security;
create policy segment_tenant on segment
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table segment_subscription enable row level security;
alter table segment_subscription force row level security;
create policy segment_subscription_tenant on segment_subscription
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table lead_selection enable row level security;
alter table lead_selection force row level security;
create policy lead_selection_tenant on lead_selection
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- labels and custom fields --------------------------------------------------
alter table lead_label enable row level security;
alter table lead_label force row level security;
create policy lead_label_tenant on lead_label
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table custom_field enable row level security;
alter table custom_field force row level security;
create policy custom_field_tenant on custom_field
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table custom_field_index enable row level security;
alter table custom_field_index force row level security;
create policy custom_field_index_tenant on custom_field_index
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- import --------------------------------------------------------------------
alter table import_template enable row level security;
alter table import_template force row level security;
create policy import_template_tenant on import_template
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_source enable row level security;
alter table import_source force row level security;
create policy import_source_tenant on import_source
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_batch enable row level security;
alter table import_batch force row level security;
create policy import_batch_tenant on import_batch
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row enable row level security;
alter table import_row force row level security;
create policy import_row_tenant on import_row
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_reconciliation_line enable row level security;
alter table import_reconciliation_line force row level security;
create policy import_reconciliation_line_tenant on import_reconciliation_line
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- verification --------------------------------------------------------------
alter table verification_result enable row level security;
alter table verification_result force row level security;
create policy verification_result_tenant on verification_result
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- providers, cache, ledger, caps --------------------------------------------
alter table provider enable row level security;
alter table provider force row level security;
create policy provider_tenant on provider
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_chain enable row level security;
alter table provider_chain force row level security;
create policy provider_chain_tenant on provider_chain
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- provider_cache uses cache_scope, not workspace_id: an entry is visible to its owning workspace,
-- and an instance-shared entry (the all-zero scope) is readable by everyone. Writes are always
-- scoped, so one workspace can never write into another's cache or forge a shared entry from a
-- tenant connection.
alter table provider_cache enable row level security;
alter table provider_cache force row level security;
create policy provider_cache_tenant on provider_cache
  using      (cache_scope = tp_current_workspace()
              or cache_scope = '00000000-0000-0000-0000-000000000000'::uuid)
  with check (cache_scope = tp_current_workspace());

alter table provider_call enable row level security;
alter table provider_call force row level security;
create policy provider_call_tenant on provider_call
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table spend_cap enable row level security;
alter table spend_cap force row level security;
create policy spend_cap_tenant on spend_cap
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_spend_counter enable row level security;
alter table provider_spend_counter force row level security;
create policy provider_spend_counter_tenant on provider_spend_counter
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- batches and AI ------------------------------------------------------------
alter table provider_batch enable row level security;
alter table provider_batch force row level security;
create policy provider_batch_tenant on provider_batch
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit enable row level security;
alter table provider_batch_unit force row level security;
create policy provider_batch_unit_tenant on provider_batch_unit
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table ai_prompt enable row level security;
alter table ai_prompt force row level security;
create policy ai_prompt_tenant on ai_prompt
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table ai_prompt_version enable row level security;
alter table ai_prompt_version force row level security;
create policy ai_prompt_version_tenant on ai_prompt_version
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table ai_generation enable row level security;
alter table ai_generation force row level security;
create policy ai_generation_tenant on ai_generation
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- provenance ----------------------------------------------------------------
alter table field_provenance enable row level security;
alter table field_provenance force row level security;
create policy field_provenance_tenant on field_provenance
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- suppression ---------------------------------------------------------------
alter table suppression_entry enable row level security;
alter table suppression_entry force row level security;
create policy suppression_entry_tenant on suppression_entry
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

-- Partitions: enabled, forced AND policied individually. A partition with RLS enabled and no
-- policy of its own denies every row on direct access, which silently breaks a maintenance
-- statement that names a partition (a retention DELETE, a reindex-and-swap) and fails the RLS
-- coverage test in design-ops-security §10.12.3, which requires at least one policy per table.
-- Each partition therefore carries the identical tenant policy, so naming a partition directly
-- behaves exactly like going through the parent.

alter table import_row_p00 enable row level security;
alter table import_row_p00 force row level security;
create policy import_row_p00_tenant on import_row_p00
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p01 enable row level security;
alter table import_row_p01 force row level security;
create policy import_row_p01_tenant on import_row_p01
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p02 enable row level security;
alter table import_row_p02 force row level security;
create policy import_row_p02_tenant on import_row_p02
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p03 enable row level security;
alter table import_row_p03 force row level security;
create policy import_row_p03_tenant on import_row_p03
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p04 enable row level security;
alter table import_row_p04 force row level security;
create policy import_row_p04_tenant on import_row_p04
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p05 enable row level security;
alter table import_row_p05 force row level security;
create policy import_row_p05_tenant on import_row_p05
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p06 enable row level security;
alter table import_row_p06 force row level security;
create policy import_row_p06_tenant on import_row_p06
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p07 enable row level security;
alter table import_row_p07 force row level security;
create policy import_row_p07_tenant on import_row_p07
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p08 enable row level security;
alter table import_row_p08 force row level security;
create policy import_row_p08_tenant on import_row_p08
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p09 enable row level security;
alter table import_row_p09 force row level security;
create policy import_row_p09_tenant on import_row_p09
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p10 enable row level security;
alter table import_row_p10 force row level security;
create policy import_row_p10_tenant on import_row_p10
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p11 enable row level security;
alter table import_row_p11 force row level security;
create policy import_row_p11_tenant on import_row_p11
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p12 enable row level security;
alter table import_row_p12 force row level security;
create policy import_row_p12_tenant on import_row_p12
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p13 enable row level security;
alter table import_row_p13 force row level security;
create policy import_row_p13_tenant on import_row_p13
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p14 enable row level security;
alter table import_row_p14 force row level security;
create policy import_row_p14_tenant on import_row_p14
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table import_row_p15 enable row level security;
alter table import_row_p15 force row level security;
create policy import_row_p15_tenant on import_row_p15
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p00 enable row level security;
alter table provider_batch_unit_p00 force row level security;
create policy provider_batch_unit_p00_tenant on provider_batch_unit_p00
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p01 enable row level security;
alter table provider_batch_unit_p01 force row level security;
create policy provider_batch_unit_p01_tenant on provider_batch_unit_p01
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p02 enable row level security;
alter table provider_batch_unit_p02 force row level security;
create policy provider_batch_unit_p02_tenant on provider_batch_unit_p02
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p03 enable row level security;
alter table provider_batch_unit_p03 force row level security;
create policy provider_batch_unit_p03_tenant on provider_batch_unit_p03
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p04 enable row level security;
alter table provider_batch_unit_p04 force row level security;
create policy provider_batch_unit_p04_tenant on provider_batch_unit_p04
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p05 enable row level security;
alter table provider_batch_unit_p05 force row level security;
create policy provider_batch_unit_p05_tenant on provider_batch_unit_p05
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p06 enable row level security;
alter table provider_batch_unit_p06 force row level security;
create policy provider_batch_unit_p06_tenant on provider_batch_unit_p06
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p07 enable row level security;
alter table provider_batch_unit_p07 force row level security;
create policy provider_batch_unit_p07_tenant on provider_batch_unit_p07
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p08 enable row level security;
alter table provider_batch_unit_p08 force row level security;
create policy provider_batch_unit_p08_tenant on provider_batch_unit_p08
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p09 enable row level security;
alter table provider_batch_unit_p09 force row level security;
create policy provider_batch_unit_p09_tenant on provider_batch_unit_p09
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p10 enable row level security;
alter table provider_batch_unit_p10 force row level security;
create policy provider_batch_unit_p10_tenant on provider_batch_unit_p10
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p11 enable row level security;
alter table provider_batch_unit_p11 force row level security;
create policy provider_batch_unit_p11_tenant on provider_batch_unit_p11
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p12 enable row level security;
alter table provider_batch_unit_p12 force row level security;
create policy provider_batch_unit_p12_tenant on provider_batch_unit_p12
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p13 enable row level security;
alter table provider_batch_unit_p13 force row level security;
create policy provider_batch_unit_p13_tenant on provider_batch_unit_p13
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p14 enable row level security;
alter table provider_batch_unit_p14 force row level security;
create policy provider_batch_unit_p14_tenant on provider_batch_unit_p14
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_batch_unit_p15 enable row level security;
alter table provider_batch_unit_p15 force row level security;
create policy provider_batch_unit_p15_tenant on provider_batch_unit_p15
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_default enable row level security;
alter table provider_call_default force row level security;
create policy provider_call_default_tenant on provider_call_default
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_p202608 enable row level security;
alter table provider_call_p202608 force row level security;
create policy provider_call_y2026m08_tenant on provider_call_p202608
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_p202609 enable row level security;
alter table provider_call_p202609 force row level security;
create policy provider_call_y2026m09_tenant on provider_call_p202609
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_p202610 enable row level security;
alter table provider_call_p202610 force row level security;
create policy provider_call_y2026m10_tenant on provider_call_p202610
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_p202611 enable row level security;
alter table provider_call_p202611 force row level security;
create policy provider_call_y2026m11_tenant on provider_call_p202611
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table provider_call_p202612 enable row level security;
alter table provider_call_p202612 force row level security;
create policy provider_call_y2026m12_tenant on provider_call_p202612
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_default enable row level security;
alter table field_provenance_default force row level security;
create policy field_provenance_default_tenant on field_provenance_default
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_p202608 enable row level security;
alter table field_provenance_p202608 force row level security;
create policy field_provenance_y2026m08_tenant on field_provenance_p202608
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_p202609 enable row level security;
alter table field_provenance_p202609 force row level security;
create policy field_provenance_y2026m09_tenant on field_provenance_p202609
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_p202610 enable row level security;
alter table field_provenance_p202610 force row level security;
create policy field_provenance_y2026m10_tenant on field_provenance_p202610
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_p202611 enable row level security;
alter table field_provenance_p202611 force row level security;
create policy field_provenance_y2026m11_tenant on field_provenance_p202611
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());

alter table field_provenance_p202612 enable row level security;
alter table field_provenance_p202612 force row level security;
create policy field_provenance_y2026m12_tenant on field_provenance_p202612
  using      (workspace_id = tp_current_workspace())
  with check (workspace_id = tp_current_workspace());


-- ---------------------------------------------------------------------------
-- MERGE FIX. Slice 40 wrote no GRANT statements at all: every one of its 33
-- tables was reachable only through the blanket ALTER DEFAULT PRIVILEGES in
-- 0001, which this merge removes (it silently re-granted UPDATE and DELETE on
-- every append-only table in the schema). The grants are therefore written out
-- here, explicitly, with the append-only ledgers kept append-only.
-- ---------------------------------------------------------------------------
grant select, insert, update, delete on
    lead, lead_list, lead_list_member, segment, segment_subscription, lead_selection,
    lead_label, custom_field, custom_field_index,
    import_template, import_source, import_batch, import_row, import_reconciliation_line,
    verification_result, domain_mx_cache, disposable_domain,
    provider, provider_chain, provider_cache, spend_cap, provider_spend_counter,
    provider_batch, provider_batch_unit,
    ai_prompt, ai_prompt_version, ai_generation,
    suppression_entry, instance_suppression_entry
to outhey_app;

-- Append-only by privilege, not by convention: a spend ledger, a provenance log
-- and an erasure record are evidence. The application inserts and reads them and
-- can do nothing else; correcting one is a migration, which is the point.
grant select, insert on provider_call, field_provenance, lead_tombstone to outhey_app;

-- Seeded catalogue: read-only at runtime, extended by migration.
grant select on drop_reason to outhey_app;

grant select on
    lead, lead_label, lead_list, segment, verification_result, import_batch,
    provider_call, suppression_entry, drop_reason
to outhey_analytics_ro;

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('instance_suppression_entry',
     'Instance-admin object by definition: a do-not-contact record that must outrank every workspace.');
