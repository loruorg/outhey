-- ---------------------------------------------------------------------------
-- MERGE ADDITION (§4.3 R-1). `file` had no owning slice: slice 10 (avatars,
-- branding logos), slice 30 (`sequence_variant_attachment.file_id`) and slice 50
-- (`scheduled_message.attachment_file_ids[]`) all referenced it and all left the
-- FK dangling. One workspace-scoped table closes three dangling references.
-- ---------------------------------------------------------------------------
create table file (
    id                uuid        primary key,
    workspace_id      uuid        references workspace(id) on delete cascade,
    kind              text        not null
        check (kind in ('avatar','logo','favicon','attachment','import_source',
                        'export','report','inbound_attachment')),
    filename          text        not null check (length(filename) between 1 and 255),
    content_type      text        not null check (length(content_type) between 3 and 255),
    byte_size         bigint      not null check (byte_size >= 0),
    sha256            bytea       not null check (octet_length(sha256) = 32),
    -- Storage is a local path under TP_DATA_DIR or an S3-style key; the backend
    -- is instance configuration, never a per-row secret.
    storage_backend   text        not null default 'local'
        check (storage_backend in ('local','s3')),
    storage_key       text        not null check (length(storage_key) between 1 and 1024),
    -- Set for user-visible uploads; NULL for files the system wrote.
    uploaded_by_user_id uuid      references app_user(id) on delete set null,
    scan_state        text        not null default 'skipped'
        check (scan_state in ('skipped','pending','clean','infected')),
    expires_at        timestamptz,
    deleted_at        timestamptz,
    created_at        timestamptz not null default now(),
    -- An avatar has no workspace; every other kind does.
    constraint file_workspace_required
        check (kind = 'avatar' or workspace_id is not null)
);

create index file_workspace_idx on file (workspace_id, kind, created_at desc)
    where deleted_at is null;
create index file_sha256_idx on file (workspace_id, sha256) where deleted_at is null;
create index file_sweep_idx on file (expires_at) where expires_at is not null and deleted_at is null;

alter table file enable row level security;
alter table file force  row level security;
-- Avatars are instance-global (workspace_id is null) and readable by their owner;
-- everything else is strictly tenant-scoped.
create policy file_tenant_or_avatar on file for all to public
    using      (workspace_id = tp_current_workspace()
                or (workspace_id is null and uploaded_by_user_id = tp_current_user()))
    with check (workspace_id = tp_current_workspace()
                or (workspace_id is null and uploaded_by_user_id = tp_current_user()));

insert into rls_exempt_table (table_name, reason) values
    ('file', 'Avatar rows are instance-global (workspace_id is null) and scoped to their '
             'uploader; every other kind carries workspace_id and is tenant-scoped by the '
             'same policy.');

grant select, insert, update, delete on file to outhey_app;

-- The three dangling references from slice 10, now constrained.
alter table app_user add constraint app_user_avatar_file_fkey
    foreign key (avatar_file_id) references file(id) on delete set null;
alter table workspace_branding add constraint workspace_branding_logo_file_fkey
    foreign key (logo_file_id) references file(id) on delete set null;
alter table workspace_branding add constraint workspace_branding_logo_dark_file_fkey
    foreign key (logo_dark_file_id) references file(id) on delete set null;
alter table workspace_branding add constraint workspace_branding_favicon_file_fkey
    foreign key (favicon_file_id) references file(id) on delete set null;
