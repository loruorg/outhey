create table lead (
    id                          uuid        not null,
    workspace_id                uuid        not null references workspace (id) on delete cascade,

    -- Identity ------------------------------------------------------------------
    -- email is the address exactly as supplied (display form, case preserved).
    email                       text,
    -- email_normalized is the dedupe key. Computed in Rust; see §0.4. Never a generated column.
    email_normalized            text,
    email_normalization_version smallint    not null default 1,
    -- sha256 of email_normalized, kept on the row so suppression checks, hashed exports and
    -- erasure tombstones never have to recompute it and never have to read the plaintext.
    email_sha256                bytea,
    -- Fallback identity for a lead that has no address yet (discovery result awaiting find.email).
    -- LinkedIn URN, else normalized_full_name || '|' || company_domain.
    identity_key                text,

    -- Person --------------------------------------------------------------------
    first_name                  text,
    last_name                   text,
    full_name                   text,
    title                       text,
    seniority                   text,
    department                  text,
    phone                       text,
    linkedin_url                text,
    linkedin_urn                text,

    -- Company -------------------------------------------------------------------
    company_name                text,
    -- Registrable domain (eTLD+1), lowercased. Drives company-level suppression and the
    -- per-recipient-company daily ceiling of F-237, which is enforced globally, not per campaign.
    company_domain              text,
    website                     text,
    industry                    text,
    employee_count              integer,

    -- Location and time ---------------------------------------------------------
    city                        text,
    state                       text,
    country                     text,                       -- ISO 3166-1 alpha-2, uppercase
    timezone_tz                 text,                       -- IANA zone
    timezone_source             text        not null default 'none',

    -- Verification (denormalised current state; history lives in verification_result) ---------
    email_status                text        not null default 'unverified',
    email_status_source         text        not null default 'none',
    email_status_sub            text,
    email_checked_at            timestamptz,
    email_status_provider_id    uuid,                       -- FK added in §8 (provider)

    -- Classification ------------------------------------------------------------
    label_id                    uuid,                       -- FK added in §4 (lead_label)
    label_set_by                text,
    label_confidence            real,
    label_set_at                timestamptz,

    -- Ownership and consent -----------------------------------------------------
    owner_user_id               uuid        references app_user (id) on delete set null,
    consent_basis               text        not null default 'unknown',
    consent_source              text,
    consent_obtained_at         timestamptz,
    consent_expires_at          timestamptz,

    -- Custom data (§0.3) --------------------------------------------------------
    custom                      jsonb       not null default '{}'::jsonb,

    -- Denormalised list membership. Authoritative membership is lead_list_member; this mirror
    -- exists so "filter by list, sort by created_at, keyset-paginate" stays a single-table plan
    -- on a table with millions of rows. Maintained in the same transaction as the member row.
    list_ids                    uuid[]      not null default '{}',

    -- Engagement rollup, maintained by the sending and inbox slices ---------------
    sent_count                  integer     not null default 0,
    open_count                  integer     not null default 0,
    click_count                 integer     not null default 0,
    reply_count                 integer     not null default 0,
    bounce_count                integer     not null default 0,
    first_contacted_at          timestamptz,
    last_contacted_at           timestamptz,
    last_engaged_at             timestamptz,
    -- Count of campaigns where this lead is actively in sequence. Maintained by the campaigns
    -- slice inside the membership transaction. Reads support import dedupe scope
    -- 'workspace_and_active_campaigns' without joining campaign_lead (§0.4).
    active_campaign_count       integer     not null default 0,

    -- Suppression mirror. Authoritative check is against suppression_entry at enqueue AND at
    -- send time (F-238); this column exists so the grid can filter 'suppressed' without a join.
    suppressed_at               timestamptz,
    suppression_entry_id        uuid,                       -- FK added in §12

    -- Provenance and lifecycle --------------------------------------------------
    source_kind                 text        not null default 'manual',
    source_ref                  text,
    created_by_import_batch_id  uuid,                       -- FK added in §6
    created_by_user_id          uuid        references app_user (id) on delete set null,
    merged_into_lead_id         uuid        references lead (id) on delete set null,
    sequence_paused_at          timestamptz,                -- F-208: pause one lead everywhere
    sequence_pause_reason       text,

    -- Soft delete = the 30-day recycle bin (design-ux-flows §2.6.1).
    deleted_at                  timestamptz,
    delete_reason_code          text        references drop_reason (code) on delete restrict,
    recoverable_until           timestamptz,
    erased_at                   timestamptz,

    -- Optimistic concurrency for If-Match on lead edits (design-api §1.7).
    row_version                 integer     not null default 1,
    created_at                  timestamptz not null default now(),
    updated_at                  timestamptz not null default now(),

    -- Server-side search corpus for the grid's `q`. Immutable expression, so it can be STORED.
    search_text                 text generated always as (
        lower(
            coalesce(email, '')          || ' ' ||
            coalesce(first_name, '')     || ' ' ||
            coalesce(last_name, '')      || ' ' ||
            coalesce(company_name, '')   || ' ' ||
            coalesce(company_domain, '') || ' ' ||
            coalesce(title, '')
        )
    ) stored,

    constraint lead_pkey primary key (id),

    -- A lead must be identifiable by something.
    constraint lead_identity_present_chk check (email_normalized is not null or identity_key is not null),
    constraint lead_email_pair_chk check ((email is null) = (email_normalized is null)),
    constraint lead_email_hash_pair_chk check ((email_normalized is null) = (email_sha256 is null)),
    constraint lead_email_len_chk check (email is null or octet_length(email) <= 254),
    constraint lead_email_normalized_shape_chk check (
        email_normalized is null or email_normalized = lower(email_normalized)
    ),
    constraint lead_email_sha256_len_chk check (email_sha256 is null or octet_length(email_sha256) = 32),
    constraint lead_email_status_chk check (email_status in (
        'unverified', 'valid', 'invalid', 'risky', 'catch_all', 'unknown', 'verification_failed'
    )),
    -- 'bounce' outranks any provider assertion (design-ux-flows §2.6.6).
    constraint lead_email_status_source_chk check (email_status_source in (
        'none', 'local', 'provider', 'bounce', 'manual'
    )),
    constraint lead_email_status_sub_chk check (email_status_sub is null or email_status_sub in (
        'role', 'disposable', 'full_mailbox', 'low_confidence', 'greylisted',
        'accepts_all_recipients', 'no_mx', 'syntax', 'seg_detected'
    )),
    constraint lead_timezone_source_chk check (timezone_source in (
        'explicit', 'state', 'country', 'phone_prefix', 'none'
    )),
    constraint lead_consent_basis_chk check (consent_basis in (
        'express', 'implied_business_relationship', 'implied_publication',
        'legitimate_interest', 'unknown'
    )),
    constraint lead_label_set_by_chk check (label_set_by is null or label_set_by in ('user', 'ai', 'automation', 'import')),
    constraint lead_label_confidence_chk check (label_confidence is null or (label_confidence >= 0 and label_confidence <= 1)),
    constraint lead_source_kind_chk check (source_kind in (
        'manual', 'api', 'csv_import', 'google_sheets', 'hubspot', 'pipedrive',
        'sql_source', 'url_source', 'discovery', 'webhook', 'website_visitor', 'segment_subscription'
    )),
    constraint lead_country_shape_chk check (country is null or country ~ '^[A-Z]{2}$'),
    constraint lead_custom_object_chk check (jsonb_typeof(custom) = 'object'),
    -- Hard ceiling on one lead's custom payload. 8 KiB per value × 200 keys is the API bound;
    -- this stops one pathological row from forcing the whole table off the page.
    constraint lead_custom_size_chk check (pg_column_size(custom) <= 262144),
    constraint lead_counts_nonneg_chk check (
        sent_count >= 0 and open_count >= 0 and click_count >= 0
        and reply_count >= 0 and bounce_count >= 0 and active_campaign_count >= 0
    ),
    constraint lead_employee_count_chk check (employee_count is null or employee_count >= 0),
    constraint lead_erased_implies_deleted_chk check (erased_at is null or deleted_at is not null),
    constraint lead_delete_pair_chk check ((deleted_at is null) = (delete_reason_code is null)),
    constraint lead_merged_not_self_chk check (merged_into_lead_id is null or merged_into_lead_id <> id)
);

-- ---------------------------------------------------------------------------
-- Identity / dedupe
-- ---------------------------------------------------------------------------
-- The dedupe rule, as a constraint. Partial on deleted_at so a soft-deleted lead in the recycle
-- bin does not block re-importing the same person — which is the exact case where a hard unique
-- index would force us to either resurrect silently or reject visibly-recoverable data.
create unique index lead_workspace_email_uidx
    on lead (workspace_id, email_normalized)
    where deleted_at is null and email_normalized is not null;

create unique index lead_workspace_identity_key_uidx
    on lead (workspace_id, identity_key)
    where deleted_at is null and email_normalized is null and identity_key is not null;

-- Suppression matching at enqueue and at send time joins on the hash, never the plaintext.
create index lead_workspace_email_sha256_idx
    on lead (workspace_id, email_sha256)
    where deleted_at is null and email_sha256 is not null;

-- ---------------------------------------------------------------------------
-- The grid: keyset pagination on (sort_key, id). OFFSET is banned by design-ux-flows §2.6.1.
-- One index per offered sort column; all four are partial on deleted_at so the recycle bin does
-- not inflate them.
-- ---------------------------------------------------------------------------
create index lead_grid_created_idx
    on lead (workspace_id, created_at desc, id desc)
    where deleted_at is null;

create index lead_grid_email_idx
    on lead (workspace_id, email_normalized, id)
    where deleted_at is null;

create index lead_grid_company_idx
    on lead (workspace_id, company_name, id)
    where deleted_at is null;

create index lead_grid_last_contacted_idx
    on lead (workspace_id, last_contacted_at desc nulls last, id desc)
    where deleted_at is null;

-- ---------------------------------------------------------------------------
-- Server-side filters
-- ---------------------------------------------------------------------------
-- email_status is the single most-used filter (the verification funnel) and it is low-cardinality,
-- so it leads a composite that still supports the default sort without a second sort step.
create index lead_status_created_idx
    on lead (workspace_id, email_status, created_at desc, id desc)
    where deleted_at is null;

create index lead_label_idx
    on lead (workspace_id, label_id, created_at desc, id desc)
    where deleted_at is null and label_id is not null;

create index lead_owner_idx
    on lead (workspace_id, owner_user_id, created_at desc, id desc)
    where deleted_at is null and owner_user_id is not null;

-- Company-level ceilings (F-237) and company suppression matching.
create index lead_company_domain_idx
    on lead (workspace_id, company_domain, id)
    where deleted_at is null and company_domain is not null;

-- Minority predicates get partial indexes; the majority case (not suppressed, not paused,
-- not in a campaign) is left to a bitmap AND with one of the composites above.
create index lead_suppressed_idx
    on lead (workspace_id, suppressed_at desc)
    where deleted_at is null and suppressed_at is not null;

create index lead_active_campaign_idx
    on lead (workspace_id, id)
    where deleted_at is null and active_campaign_count > 0;

create index lead_paused_idx
    on lead (workspace_id, sequence_paused_at desc)
    where deleted_at is null and sequence_paused_at is not null;

-- Recycle-bin sweeper and "restore what I deleted" both scan this.
create index lead_recycle_idx
    on lead (workspace_id, recoverable_until)
    where deleted_at is not null and erased_at is null;

-- Undo an import: delete exactly the leads it created.
create index lead_created_by_batch_idx
    on lead (created_by_import_batch_id, id)
    where created_by_import_batch_id is not null;

-- List membership mirror (§2 note on list_ids).
create index lead_list_ids_gin on lead using gin (list_ids)
    where deleted_at is null;

-- ---------------------------------------------------------------------------
-- Custom fields (§0.3) and free-text search
-- ---------------------------------------------------------------------------
create index lead_custom_gin on lead using gin (custom jsonb_path_ops);

-- REQUIRED, not optional: the grid's `q` is a substring match across email, name and company
-- (design-api §4.11.2). A tsvector cannot answer an infix substring, and a btree cannot answer a
-- leading wildcard. Trigram is the only structure that serves this query at millions of rows.
-- Cost, stated: this is the largest index on the table. gin_trgm_ops with fastupdate off, because
-- the pending-list flush would otherwise land on whichever unlucky import transaction triggers it.
create index lead_search_trgm on lead using gin (search_text gin_trgm_ops) with (fastupdate = off);

-- The engagement rollup is updated on every send, open, click and reply. Leave room for HOT
-- updates so that churn does not rewrite the trigram and GIN indexes.
alter table lead set (fillfactor = 85, autovacuum_vacuum_scale_factor = 0.05,
                      autovacuum_analyze_scale_factor = 0.02);

create table lead_tombstone (
    id            uuid        not null,
    workspace_id  uuid        not null references workspace (id) on delete cascade,
    -- The only surviving identifier. There is deliberately no email, no name, no lead_id.
    email_sha256  bytea       not null,
    erased_at     timestamptz not null default now(),
    erased_by_user_id uuid    references app_user (id) on delete set null,
    reason        text        not null,
    -- Proof link into the append-only event log, so the erasure is auditable without
    -- the erased content surviving inside the audit record.
    event_id      uuid,
    constraint lead_tombstone_pkey primary key (id),
    constraint lead_tombstone_hash_len_chk check (octet_length(email_sha256) = 32),
    constraint lead_tombstone_reason_chk check (reason in ('gdpr_erasure', 'operator_request', 'retention_expiry'))
);

create unique index lead_tombstone_uidx on lead_tombstone (workspace_id, email_sha256);
