-- ---------------------------------------------------------------------------
-- Data lifecycle: the durable half of erasure, and two catalogue corrections
-- the retention engine needs in order to do anything at all.
--
-- Numbered 0170 rather than 0165 on purpose. Several packages are landing
-- migrations in the 0160s at the same time and sqlx orders by version with no
-- requirement that versions be contiguous (0021 → 0060 is already a 38-wide
-- gap). A distinctive number is a merge that does not have to be resolved.
-- ---------------------------------------------------------------------------

-- ── 1. The erasure certificate ─────────────────────────────────────────────
--
-- The tension this table exists to resolve, stated plainly because it is the
-- hard part of the feature:
--
--   An erasure has to be *provable* — "we deleted this person on 3 June, and
--   here is everything we touched" — and it has to be provable **without
--   keeping the person**. A certificate that named the address would be a
--   register of every data subject who ever asked to be forgotten, which is
--   worse than the record it replaces.
--
-- The resolution here has three parts:
--
--   a. **The subject is a hash, never an address.** `subject_sha256` is
--      sha256 of the normalised address — the same digest `lead.email_sha256`,
--      `lead_tombstone.email_sha256` and `suppression_entry.value_sha256`
--      already carry. A controller answering "did you erase me?" hashes the
--      address the requester supplies and looks it up. Nobody can enumerate
--      the subjects from the table.
--   b. **Coverage is table names and counts, never values.** `coverage` is
--      `[{"table": "...", "rows_deleted": n, "rows_anonymized": n}]`. It is a
--      shape check, not a payload: a jsonb CHECK forbids any object key other
--      than those three, so a future caller cannot quietly start storing the
--      erased content in the audit record for it.
--   c. **The certificate is signed, and outlives the job.** `job.result` is
--      where an export's summary lives, but `job` rows are archived into a
--      partitioned `job_archive` that retention drops after six months — so a
--      certificate stored only there would expire before most DPAs' record
--      -keeping obligation does. This row is never dropped by retention (see
--      the deny-list in `tp_app::services::retention`), and its `signature` is
--      an HMAC over the canonical body under a key derived from the instance
--      master key, so a certificate edited in the database stops verifying.
--
-- What is deliberately *not* here: the address, the name, the lead id, the
-- message ids, any part of the erased content. `lead_tombstone` already holds
-- the one surviving identifier and this table points at it.
-- The shape check, as a function, because PostgreSQL forbids a subquery inside a
-- CHECK constraint and `jsonb_array_elements` / `jsonb_object_keys` are
-- set-returning. IMMUTABLE and parallel safe: it reads nothing but its argument.
create or replace function tp_erasure_coverage_ok(p_coverage jsonb) returns boolean
    language sql immutable parallel safe
as $$
    select jsonb_typeof(p_coverage) = 'array'
       and not exists (
            select 1
              from jsonb_array_elements(p_coverage) as element
             where jsonb_typeof(element.value) <> 'object'
                or exists (
                    select 1 from jsonb_object_keys(element.value) as key
                     where key not in ('table', 'rows_deleted', 'rows_anonymized')
                )
       )
$$;

comment on function tp_erasure_coverage_ok(jsonb) is
    'Coverage is a shape, not a bag: table name and two counts, nothing else. This is '
    'what stops the erased content being smuggled into the record of its own deletion, '
    'and it is a constraint rather than a code review because code reviews end.';

create table erasure_certificate (
    id                 uuid        primary key,
    workspace_id       uuid        not null references workspace(id) on delete cascade,
    -- The `gdpr.erase` job. NOT a foreign key: job rows are archived and then
    -- dropped, and a certificate that could not outlive its job would defeat
    -- the point of the table.
    job_id             uuid,
    -- sha256 of the normalised address. The only identifier, by design.
    subject_sha256     bytea       not null
        check (octet_length(subject_sha256) = 32),
    requested_at       timestamptz not null,
    completed_at       timestamptz not null,
    requested_by_user_id uuid      references app_user(id) on delete set null,
    -- [{"table":"lead","rows_deleted":1,"rows_anonymized":0}, …]
    coverage           jsonb       not null default '[]'::jsonb,
    rows_deleted       bigint      not null default 0 check (rows_deleted    >= 0),
    rows_anonymized    bigint      not null default 0 check (rows_anonymized >= 0),
    -- True when a hash-only suppression entry survives the erasure, which is
    -- the one retention that protects the data subject rather than the
    -- operator. Recorded because the certificate has to say so (design-api
    -- §4.25).
    suppression_hash_retained boolean not null,
    tombstone_id       uuid        references lead_tombstone(id) on delete set null,
    -- The proof link into the append-only event log.
    event_id           uuid,
    -- HMAC-SHA256 over the canonical certificate body.
    signature          bytea       not null check (octet_length(signature) = 32),
    -- Which master key version derived the signing key, so a rotated instance
    -- can still verify an old certificate.
    signature_version  int         not null check (signature_version > 0),
    created_at         timestamptz not null default now(),

    -- Coverage is a shape, not a bag. Every element must be an object whose
    -- keys are exactly the three above — so "we'll just tuck the address in
    -- here" is refused by the database rather than by a code review.
    constraint erasure_certificate_coverage_shape
        check (tp_erasure_coverage_ok(coverage))
);

-- "Did you erase me?" — one indexed lookup on a hash.
create unique index erasure_certificate_subject_uidx
    on erasure_certificate (workspace_id, subject_sha256, completed_at);
-- The list screen, newest first.
create index erasure_certificate_ws_idx
    on erasure_certificate (workspace_id, completed_at desc);
create index erasure_certificate_job_idx
    on erasure_certificate (job_id) where job_id is not null;

alter table erasure_certificate enable row level security;
alter table erasure_certificate force  row level security;
create policy erasure_certificate_tenant on erasure_certificate
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

grant select, insert on erasure_certificate to outhey_app;
-- No UPDATE and no DELETE grant. A certificate is an assertion about the past;
-- the application has no legitimate reason to change one, and withholding the
-- privilege is stronger than withholding the code path.

comment on table erasure_certificate is
    'Proof that an erasure happened and what it covered, carrying no erased content: '
    'the subject is a sha256, the coverage is table names and counts, and the row is '
    'signed. Never dropped by retention.';


-- ── 2. Retention catalogue corrections ─────────────────────────────────────
--
-- `retention_class` in 0144 points two classes at `message_artifact`, a table
-- that does not exist in this schema — 0112 shipped `smtp_transcript` and 0120
-- shipped `message_raw` instead. A retention engine driven by the catalogue
-- would silently skip both, which is the largest storage line in the product
-- (design-schema.md §7.5) quietly never being pruned.
--
-- `bytes_only` needs to know which column holds the payload, which the
-- catalogue had no way to say. Adding it here keeps the engine table-driven
-- instead of carrying a hardcoded map that drifts from the schema.
alter table retention_class
    add column if not exists payload_column   text,
    add column if not exists time_column      text,
    add column if not exists purged_at_column text,
    add column if not exists pin_column       text;

update retention_class
   set target_table = 'message_raw', payload_column = 'raw', time_column = 'occurred_at',
       purged_at_column = 'purged_at'
 where key = 'message_raw';
update retention_class
   set target_table = 'smtp_transcript', payload_column = 'exchanges', time_column = 'started_at',
       pin_column = 'pinned_incident_id'
 where key = 'smtp_transcript';
update retention_class set time_column = 'occurred_at'  where key = 'message_event';
update retention_class set time_column = 'occurred_at'  where key = 'event_log';
update retention_class set time_column = 'created_at'   where key = 'webhook_delivery';
update retention_class set time_column = 'finished_at'  where key = 'job_history';
update retention_class set time_column = 'day'          where key in ('analytics_fine','analytics_coarse');
update retention_class set time_column = 'expires_at'   where key = 'idempotency_key';
update retention_class set time_column = 'window_start' where key = 'rate_bucket';
update retention_class set time_column = 'bucket'       where key = 'send_counter';
update retention_class set time_column = 'created_at'   where key = 'notification_delivery';
update retention_class set time_column = 'bucket_hour'  where key = 'usage_bucket';
update retention_class set time_column = 'accessed_at'  where key = 'report_share_access';

comment on column retention_class.payload_column is
    'For method = bytes_only: the column set to NULL. The counting row survives, so '
    '"artefacts purged" stays distinguishable from "never captured".';
comment on column retention_class.time_column is
    'The column a row_delete or bytes_only cutoff compares against. Ignored for '
    'partition_drop, which compares partition-name suffixes instead.';
comment on column retention_class.purged_at_column is
    'Set to now() alongside the payload, because "raw IS NULL" alone cannot be told '
    'apart from "never captured" and those are different facts (design-schema §7.5).';
comment on column retention_class.pin_column is
    'When retention_policy.pin_incident_referenced is on, rows with this column set '
    'are left alone: "the evidence for this incident disappeared" must be impossible.';


-- ── 3. Event catalogue rows for the lifecycle events ───────────────────────
--
-- `event.type` is a foreign key into `webhook_event_type` and
-- `tp_db::repo::event::append` returns `UnknownType` rather than writing when
-- the catalogue has no row — so without these, an erasure would leave no proof
-- link in the event log at all. `on conflict do nothing`: the package that owns
-- the full catalogue may seed the same names, and this must not fight it.
insert into webhook_event_type (name, category, description, payload_schema_ref) values
    ('export_ready', 'system',
     'A workspace or data-subject export finished and its signed download is available.',
     '#/components/schemas/ExportReadyEvent'),
    ('data_erased', 'system',
     'A data subject was erased. Carries the certificate id and a subject hash, never an address.',
     '#/components/schemas/DataErasedEvent'),
    ('retention_pruned', 'system',
     'A retention class was pruned. Carries the class, the cutoff and what was removed.',
     '#/components/schemas/RetentionPrunedEvent')
on conflict (name) do nothing;

-- Harden anything the statements above touched (see 0001). Idempotent.
select tp_harden_all_partitions();
