//! Queries and row structs for the `file` aggregate.
//!
//! One table backs every stored blob: uploaded CSVs, the **rejects file** an
//! import produces, exports, avatars and attachments. The row is the metadata
//! and the permission boundary; the bytes live under `TP_DATA_DIR` or in an
//! S3-style bucket, addressed by `storage_key`.
//!
//! # Why the rejects file is a `file` row and not a stream
//!
//! Because the binding rule says a drop must be **recoverable**, and a
//! download that has to be regenerated is a download that stops working when
//! the batch is swept. A `file` row with a digest and an expiry is a durable,
//! auditable artefact: the operator can re-download it, `doctor` can see how
//! much space rejects are taking, and the retention sweeper has something to
//! find.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{FileId, UserId, WorkspaceId};

use crate::error::DbError;

/// A stored blob's metadata.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FileRow {
    /// Primary key.
    pub id: FileId,
    /// Tenant. Null only for an avatar, which is instance-global.
    pub workspace_id: Option<WorkspaceId>,
    /// What it is: `import_source`, `export`, `attachment`, …
    pub kind: String,
    /// The name a download is served under.
    pub filename: String,
    /// Its media type.
    pub content_type: String,
    /// Size in bytes.
    pub byte_size: i64,
    /// Digest, so a re-upload of an identical file is detectable.
    pub sha256: Vec<u8>,
    /// `local` or `s3`.
    pub storage_backend: String,
    /// Path under `TP_DATA_DIR`, or the object key.
    pub storage_key: String,
    /// Who uploaded it. Null for files the system wrote.
    pub uploaded_by_user_id: Option<UserId>,
    /// Virus-scan state.
    pub scan_state: String,
    /// When the sweeper may remove it.
    pub expires_at: Option<DateTime<Utc>>,
    /// Soft delete.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

macro_rules! file_columns {
    () => {
        "id, workspace_id, kind, filename, content_type, byte_size, sha256, storage_backend, \
         storage_key, uploaded_by_user_id, scan_state, expires_at, deleted_at, created_at"
    };
}

/// Everything needed to record a stored blob.
#[derive(Debug, Clone)]
pub struct NewFile {
    /// What it is.
    pub kind: String,
    /// Download name.
    pub filename: String,
    /// Media type.
    pub content_type: String,
    /// Size.
    pub byte_size: i64,
    /// Digest.
    pub sha256: Vec<u8>,
    /// Where the bytes are.
    pub storage_backend: String,
    /// How to find them.
    pub storage_key: String,
    /// Who uploaded it.
    pub uploaded_by_user_id: Option<UserId>,
    /// When it may be swept.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Record a stored blob.
pub async fn insert(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: FileId,
    file: &NewFile,
    now: DateTime<Utc>,
) -> Result<FileRow, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "insert into file (id, workspace_id, kind, filename, content_type, byte_size, sha256, \
             storage_backend, storage_key, uploaded_by_user_id, expires_at, created_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) returning ",
        file_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(&file.kind)
    .bind(&file.filename)
    .bind(&file.content_type)
    .bind(file.byte_size)
    .bind(&file.sha256)
    .bind(&file.storage_backend)
    .bind(&file.storage_key)
    .bind(file.uploaded_by_user_id.map(|id| id.as_uuid()))
    .bind(file.expires_at)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One file.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: FileId,
) -> Result<Option<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A file already stored with this digest and kind, if there is one.
///
/// Lets a re-upload of the same CSV reuse the stored bytes instead of writing
/// a second copy, which is the difference between a weekly 1M-row import
/// costing one file and costing fifty-two.
pub async fn find_by_digest(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    sha256: &[u8],
) -> Result<Option<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where workspace_id = $1 and kind = $2 and sha256 = $3 \
            and deleted_at is null order by created_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(sha256)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Files of one kind, newest first.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: Option<&str>,
    limit: i64,
) -> Result<Vec<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where workspace_id = $1 and ($2::text is null or kind = $2) \
            and deleted_at is null order by created_at desc, id desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a file. The bytes are removed by the sweeper, which is what
/// makes deletion survivable when object storage is briefly unreachable.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: FileId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update file set deleted_at = $3 where workspace_id = $1 and id = $2 \
            and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Files past their expiry, for the sweeper.
pub async fn expired(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where workspace_id = $1 and deleted_at is null \
            and expires_at is not null and expires_at < $2 order by expires_at limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A page of files, newest first, keyset-paged on `(created_at, id)`.
///
/// Served by `file_workspace_idx (workspace_id, kind, created_at desc) where
/// deleted_at is null`. With `kind` supplied that is a straight index walk;
/// without it the leading column is still `workspace_id` and the index is
/// scanned per kind and merged, which is the shape a mixed listing has to take
/// unless a second index on `(workspace_id, created_at desc, id desc)` is
/// added. Stated rather than discovered: the unfiltered listing is the one that
/// degrades first as a workspace accumulates attachments.
///
/// [`list`] is the older, `limit`-only form kept for its existing callers.
/// `exclude_kinds` withholds whole kinds from the page. It exists so the API
/// can hide the bulk-extract kinds from a caller who may not read them **in the
/// query** rather than by filtering the rows afterwards: dropping rows after
/// the fetch would also drop the `limit + 1` sentinel `has_more` is computed
/// from, and a page that under-reports `has_more` silently truncates a listing.
/// An empty slice excludes nothing — `kind = any('{}')` is false for every row.
pub async fn list_page(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: Option<&str>,
    exclude_kinds: &[&str],
    after: Option<(DateTime<Utc>, FileId)>,
    limit: i64,
) -> Result<Vec<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or kind = $2) \
            and not (kind = any($3::text[])) \
            and ($4::timestamptz is null or (created_at, id) < ($4, $5)) \
          order by created_at desc, id desc limit $6"
    ))
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(exclude_kinds)
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move a file's expiry.
///
/// The one retention control an operator has over a stored blob: an export
/// that is about to be swept can be kept a week longer, and an attachment that
/// should not have been kept at all can be given an expiry in the past so the
/// sweeper takes it on its next pass. `None` clears the expiry, which means
/// "keep until something deletes it" — the sweeper's index is partial on
/// `expires_at is not null`, so a cleared expiry costs nothing to skip.
///
/// Returns the stored row, so the caller reports what the database has rather
/// than what it asked for.
pub async fn set_expiry(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: FileId,
    expires_at: Option<DateTime<Utc>>,
) -> Result<Option<FileRow>, DbError> {
    sqlx::query_as::<_, FileRow>(concat!(
        "update file set expires_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        file_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(expires_at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Find a file by primary key alone, for a **v1 signed-download** token.
///
/// Not workspace-scoped, because a v1 token names no workspace: the caller of a
/// signed URL has no session, and the authorisation it does have is a MAC over
/// this exact id, verified **before** this is called. Calling it without having
/// verified the token first is the bug; the order of the two calls in the
/// handler is what prevents it.
///
/// # This does not work as `outhey_app`, and that is why it is the fallback
///
/// The doc here used to say the statement "must be run under
/// [`crate::WorkspaceScope::system`] or row-level security returns nothing".
/// The opposite is true. `file_tenant_or_avatar` admits a row when
/// `workspace_id = tp_current_workspace()`, or when the file has no workspace
/// and `uploaded_by_user_id = tp_current_user()`. The system scope empties
/// *both* of those GUCs, so it is the scope under which the row is invisible.
/// Measured with a row seeded as the owner: owner 1, non-superuser member of
/// `outhey_app` 0. Nothing about the system scope ever made this read work —
/// `rolbypassrls` on the shipped superuser connection did (#69).
///
/// The repair (#75) is in the token, not here: `tp_api::v1::files::sign_link`
/// now signs the workspace into a `2.` body, and `download_file` reads the row
/// with [`find`] under `system_for(that workspace)`, where the ordinary tenant
/// arm admits it. Adding a `tp_is_system()` arm to `file` would have worked too
/// and is the wrong trade, because it would make every tenant's files readable
/// from any system-scoped connection in the process.
///
/// **This function is reachable only from the v1 arm** of `download_file`,
/// which exists so links minted before that deploy keep working for the six
/// hours they remain valid. Delete both once no v1 token can still be inside
/// its window.
pub async fn find_signed(conn: &mut PgConnection, id: FileId) -> Result<Option<FileRow>, DbError> {
    // outhey:cross-tenant-ok the caller holds a MAC this instance minted over
    // this exact file id; there is no session to scope by and the token is the
    // authorisation.
    sqlx::query_as::<_, FileRow>(concat!(
        "select ",
        file_columns!(),
        " from file where id = $1 and deleted_at is null"
    ))
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Is this file referenced by something that would break if it went away?
///
/// `DELETE /files/{id}` answers `409 resource_in_use` rather than silently
/// orphaning a sequence variant's attachment or a workspace's logo. Every
/// reference is a declared foreign key in the schema, so this is the complete
/// set rather than the set somebody remembered: `sequence_variant_attachment`,
/// `workspace_branding` (three columns) and `app_user.avatar_file_id`.
///
/// `scheduled_message.attachment_file_ids` is a `uuid[]` and is checked with
/// the array containment operator, which is why it is listed separately.
pub async fn references(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: FileId,
) -> Result<Vec<String>, DbError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "select 'sequence_variant_attachment' from sequence_variant_attachment \
          where workspace_id = $1 and file_id = $2 limit 1 \
         union all \
         select 'workspace_branding' from workspace_branding \
          where workspace_id = $1 \
            and $2 in (logo_file_id, logo_dark_file_id, favicon_file_id) limit 1 \
         union all \
         select 'scheduled_message' from scheduled_message \
          where workspace_id = $1 and attachment_file_ids @> array[$2]::uuid[] limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

/// How much space one kind of file is using, so the import screen can state
/// the staging cost **before** the file is accepted rather than after.
pub async fn bytes_used(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
) -> Result<i64, DbError> {
    let (total,): (Option<i64>,) = sqlx::query_as(
        "select sum(byte_size) from file \
          where workspace_id = $1 and kind = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .fetch_one(conn)
    .await?;
    Ok(total.unwrap_or_default())
}
