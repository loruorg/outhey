//! `files` endpoints — upload, download, signed links and retention.
//!
//! One table backs every stored blob: branding logos, message attachments, the
//! CSVs an import was fed, the rejects file it produced. The row is the
//! metadata **and the permission boundary**; the bytes live under
//! `TP_STORAGE_PATH`, addressed by a `storage_key` this module mints.
//!
//! # The rule that shapes the whole module
//!
//! **A client-supplied filename never becomes a path.** It is stored as
//! metadata, it is sanitised again on the way out into `Content-Disposition`,
//! and the path actually opened is `storage/files/<workspace uuid>/<file
//! uuid>` — three server-minted components, no caller input anywhere in it. A
//! filename of `../../etc/passwd` is therefore a *label* on a row and nothing
//! else. The same rule is why the digest, not the name, is what deduplicates.
//!
//! # Content type is verified, not believed
//!
//! The `Content-Type` a client sends on a multipart part is a claim. It is
//! checked against an allow-list **and** against the bytes: a part declaring
//! `image/png` whose first eight bytes are not a PNG signature is refused. A
//! stored blob whose declared type does not match its content is how a logo
//! upload becomes an HTML page served from the product's own origin, and
//! `X-Content-Type-Options: nosniff` on the way out is the second half of that
//! defence rather than the whole of it.
//!
//! # The kind is part of the permission
//!
//! One table backs both a workspace logo and the zip that holds every lead the
//! workspace has. `inbox_read`/`inbox_write` are **viewer** permissions, and
//! `lead_export` — which `POST /exports` and the export download both demand —
//! is not. So the row's `kind` is re-checked on every single-file route:
//! `export` and `report` need `lead_export` as well, or this module would be a
//! way round the export gate. See [`EXTRACT_KINDS`].
//!
//! # Two ways to fetch, on purpose
//!
//! - `GET /files/{id}` — authenticated, for the product itself.
//! - `GET /files/{id}/download?token=…` — **no credential**, because the point
//!   of a signed link is that it survives being handed to a script or a
//!   colleague. The MAC is the authorisation, it names one file, it expires,
//!   and it is verified *before any database access* so a scanner costs one
//!   HKDF and one HMAC and never a connection. Every refusal — forged,
//!   malformed, expired, unknown — renders identically, because distinguishing
//!   them would answer "does this file exist?" for somebody holding no valid
//!   token.
//!
//! # The workspace is inside the MAC
//!
//! A download request carries no session, so the handler has no tenant to scope
//! its connection to — and `file`'s policy admits a row by
//! `workspace_id = tp_current_workspace()`, which under a bare system scope is
//! empty. The row is therefore invisible to the application role, and the
//! endpoint answers `410` for every file on any deployment whose connection
//! cannot bypass row-level security.
//!
//! So [`sign_link`] puts the workspace **inside the signed payload** and
//! [`download_file`] opens `system_for(that workspace)` before it reads. The
//! workspace is then a value this instance signed rather than one the caller
//! supplied, which is the same reasoning `Kind::Share` in
//! `tp_db::crypto::token` already uses for a report share link. It does not
//! widen the link: the statement is still keyed on the one file id, so a leaked
//! URL exposes one blob and not a workspace.
//!
//! design-api.md §6.1's canonical payload has carried `workspace_short(8B)`
//! since it was written; this module's text body simply never did. Adding it is
//! moving towards that spec, not away from it — though the body here is still a
//! dotted string rather than §6.1's packed binary, which it has always been.
//!
//! One thing the change does cost, stated rather than discovered: the token
//! body is base64, not encryption, so anyone holding the URL can now read the
//! **workspace id** out of it as well as the file id. That is an identifier the
//! same person already sends in `X-Workspace-Id` on every authenticated request
//! and reads back in every response body, and the link was already a capability
//! to one of that workspace's files. It is a disclosure, and it is a small one.
//!
//! # The upload ceiling
//!
//! **1 MiB**, which is the instance-wide `RequestBodyLimitLayer` in
//! `crate::router`. Larger uploads need a route-level exception there — the
//! `ATTACHMENT` and `CSV_UPLOAD` constants in `crate::middleware::body_limit`
//! exist for exactly that — and the layer is applied outside every route, so a
//! bigger limit declared here would have no effect. Stated rather than
//! discovered: this endpoint accepts avatars, logos, favicons and small
//! attachments today, and raising it is one line in a file this module does not
//! own.

use axum::Json;
use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest as _, Sha256};
use tp_app::services::identity::Principal;
use tp_db::crypto::master::{KeyVersion, Keyring};
use tp_db::repo::file::{self, FileRow, NewFile};
use tp_domain::auth::Permission;
use tp_domain::ids::{FileId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{Json as ReqJson, ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_files, upload_file))
        .routes(routes!(get_file, patch_file, delete_file))
        .routes(routes!(file_metadata))
        .routes(routes!(file_link))
        .routes(routes!(download_file))
}

/// How long a minted download link is good for.
///
/// Shorter than an export's seven days on purpose: an export link is mailed to
/// a colleague and has to survive a weekend, while a file link is handed to a
/// script that is about to run. Our choice, unmeasured, and configurable only
/// by changing this constant — which is the honest state of it.
const LINK_TTL: Duration = Duration::hours(6);

/// The HKDF label for the file-download signing key.
///
/// One label per token kind: a file link, an export link and a click token are
/// signed by three different keys derived from the same master, so a compromise
/// in one cannot forge the others.
const LINK_KEY_LABEL: &[u8] = b"outhey/token/file-download/v1";

/// The domain separator inside the MAC for a **v1** body, so a tag can never be
/// replayed as one from another subsystem even if the keys were somehow the
/// same.
///
/// No longer minted. Still verified, because tokens minted before the workspace
/// went into the MAC are in circulation for up to [`LINK_TTL`] after a deploy —
/// see [`verify_link`].
const LINK_MAC_CONTEXT: &[u8] = b"outhey/file-download/v1";

/// The same, for the **v2** body — the one that carries the workspace.
///
/// A separator per token *format* and not only per subsystem. A v1 tag covers
/// `(file, expiry)` and a v2 tag covers `(workspace, file, expiry)`; signing
/// them under different separators means a tag minted for one shape cannot be
/// presented as the other, without the parser having to reason about it.
const LINK_MAC_CONTEXT_V2: &[u8] = b"outhey/file-download/v2";

/// The largest body this route can receive, set by the instance-wide limit.
const MAX_UPLOAD: usize = crate::middleware::body_limit::DEFAULT;

/// The only sort the listing accepts.
const SORT: &str = "created_at";

/// Every value the schema's `kind` CHECK constraint allows, for the listing
/// filter. Wider than [`UPLOADABLE`]: a system-written kind cannot be uploaded
/// but must still be listable, or an operator cannot see their own exports.
const KINDS: &[&str] = &[
    "avatar",
    "logo",
    "favicon",
    "attachment",
    "import_source",
    "export",
    "report",
    "inbound_attachment",
];

/// The kinds whose bytes are a **bulk extract of the workspace's own data**,
/// and which therefore need more than `inbox_read` to reach.
///
/// `export` is the zip the `export.workspace` handler writes — every lead,
/// message, campaign and reply in one file. `report` is a rendered analytics
/// artefact. Both surfaces that produce them, `POST /exports` and
/// `GET /exports/{id}/download`, demand [`Permission::LeadExport`], which an
/// **editor** holds and a **viewer** does not.
///
/// `inbox_read` and `inbox_write` are viewer permissions ("work the inbox").
/// Serving these kinds on those alone made this module a way round the export
/// gate: a viewer could `GET /files?kind=export`, then `GET /files/{id}` for
/// the whole workspace, or mint a credential-free link to it. The kind is
/// therefore re-checked against `lead_export` on every route that can read,
/// re-date or remove one.
const EXTRACT_KINDS: &[&str] = &["export", "report"];

/// The permission a file's kind demands over and above `inbox_read`, if any.
///
/// Split out from [`require_kind`] so the classification can be asserted
/// without standing up an authenticated request.
fn extra_permission(kind: &str) -> Option<Permission> {
    EXTRACT_KINDS
        .contains(&kind)
        .then_some(Permission::LeadExport)
}

/// Apply [`extra_permission`] for one row's kind.
///
/// `Ok(())` for an ordinary attachment or logo; the `lead_export` check for
/// anything in [`EXTRACT_KINDS`].
fn require_kind(scoped: &Scoped, kind: &str) -> Result<(), ApiError> {
    if let Some(permission) = extra_permission(kind) {
        scoped.tenant.require(scoped.principal(), permission)?;
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Kinds and content types
// ─────────────────────────────────────────────────────────────────────────────

/// What an operator may upload, and what each kind may contain.
///
/// The schema's `kind` CHECK constraint allows eight values; only these four
/// are things a person uploads. `export`, `report` and `inbound_attachment` are
/// written by the system — accepting one over HTTP would let a caller forge an
/// artefact the product presents as its own output. `avatar` is instance-global
/// (its `workspace_id` is null) and belongs to the user surface, not here.
const UPLOADABLE: &[(&str, &[&str])] = &[
    ("logo", IMAGE_TYPES),
    ("favicon", IMAGE_TYPES),
    ("attachment", ATTACHMENT_TYPES),
    ("import_source", TABULAR_TYPES),
];

/// Image types a branding asset may be.
///
/// **No SVG.** An SVG is a script container: served from the product's own
/// origin it can run JavaScript with the product's cookies. Rasterising one
/// server-side would be a reasonable feature; serving one is not.
const IMAGE_TYPES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];

/// Types a message attachment may be.
const ATTACHMENT_TYPES: &[&str] = &[
    "application/pdf",
    "text/plain",
    "text/csv",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "application/zip",
];

/// Types an import source may be.
const TABULAR_TYPES: &[&str] = &["text/csv", "text/plain", "application/zip"];

/// The types this module will verify against the bytes.
///
/// A type not listed here is accepted on its declaration alone, which is why
/// the allow-lists above are narrow: the guarantee is "every accepted type is
/// either signature-checked or is a text format where a signature is
/// meaningless", not "every byte is understood".
fn signature_matches(content_type: &str, bytes: &[u8]) -> bool {
    let starts = |prefix: &[u8]| bytes.starts_with(prefix);
    match content_type {
        "image/png" => starts(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
        "image/jpeg" => starts(&[0xff, 0xd8, 0xff]),
        "image/gif" => starts(b"GIF87a") || starts(b"GIF89a"),
        "image/webp" => {
            bytes.len() >= 12 && starts(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice())
        }
        "application/pdf" => starts(b"%PDF-"),
        // A zip may be empty (`PK\x05\x06`) or spanned (`PK\x07\x08`); all three
        // share the two-byte magic, which is what is worth checking.
        "application/zip" => starts(b"PK"),
        // `text/csv` and `text/plain` have no signature. Rejecting bytes that
        // are not valid UTF-8 is the only check that means anything, and it is
        // the check the importer would fail on anyway — better here, with a
        // field error, than three screens later.
        "text/csv" | "text/plain" => std::str::from_utf8(bytes).is_ok(),
        _ => false,
    }
}

/// The media type without its parameters, lowercased.
///
/// `text/csv; charset=utf-8` and `TEXT/CSV` are the same type, and comparing
/// the raw header against an allow-list would refuse both.
fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// A stored blob's metadata.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FileView {
    /// Always `"file"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: FileId,
    /// The workspace.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub workspace_id: Option<WorkspaceId>,
    /// `logo` | `favicon` | `attachment` | `import_source` | `export` |
    /// `report` | `inbound_attachment` | `avatar`.
    pub kind: String,
    /// The name a download is served under. **Metadata only** — it is never a
    /// path component.
    pub filename: String,
    /// The verified media type.
    pub content_type: String,
    /// Size in bytes.
    pub byte_size: i64,
    /// Hex digest, so a download can be verified and a re-upload deduplicated.
    pub sha256: String,
    /// `local` or `s3`.
    pub storage_backend: String,
    /// **The person** who uploaded it, and `null` when no person did — a file
    /// the system wrote, or one uploaded through an API key. A key is not a
    /// person: naming its minter here would put their name on bytes they never
    /// saw. Render `null` as **"Unknown"**, never as an empty cell — a blank
    /// beside "Uploaded by" reads as "nobody uploaded this", which is false;
    /// something uploaded it, and the audit log names the credential.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub uploaded_by_user_id: Option<UserId>,
    /// `skipped` | `pending` | `clean` | `infected`. **`skipped` is the honest
    /// default**: no scanner is linked in this build, and reporting `clean`
    /// for a file nothing examined would be a claim the product cannot make.
    pub scan_state: String,
    /// When the retention sweeper may remove it. `null` means "keep until
    /// something deletes it".
    pub expires_at: Option<DateTime<Utc>>,
    /// Uploaded.
    pub created_at: DateTime<Utc>,
}

impl FileView {
    fn new(row: &FileRow) -> Self {
        Self {
            object: "file",
            id: row.id,
            workspace_id: row.workspace_id,
            kind: row.kind.clone(),
            filename: row.filename.clone(),
            content_type: row.content_type.clone(),
            byte_size: row.byte_size,
            sha256: hex_digest(&row.sha256),
            storage_backend: row.storage_backend.clone(),
            uploaded_by_user_id: row.uploaded_by_user_id,
            scan_state: row.scan_state.clone(),
            expires_at: row.expires_at,
            created_at: row.created_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /files
// ─────────────────────────────────────────────────────────────────────────────

/// Filters for `GET /files`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct FileQuery {
    /// One kind.
    pub kind: Option<String>,
}

/// This workspace's files, newest first.
///
/// Keyset on `(created_at desc, id desc)`. With `?kind=` this walks
/// `file_workspace_idx (workspace_id, kind, created_at desc) where deleted_at
/// is null` directly. **Without it** the index's second column is unconstrained
/// and the planner scans it once per kind and merges, which is the shape a
/// mixed listing has to take until a `(workspace_id, created_at desc, id desc)`
/// index exists. Stated rather than discovered: the unfiltered listing is the
/// one that degrades first as a workspace accumulates attachments, so pass
/// `kind` where the screen knows it.
#[utoipa::path(
    get,
    path = "/files",
    tag = "files",
    params(FileQuery),
    responses(
        (status = 200, description = "A page of files"),
        (status = 400, description = "An unknown kind"),
        (status = 403, description = "Your role does not permit reading files"),
    ),
)]
async fn list_files(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<FileQuery>,
) -> Result<Json<ListResponse<FileView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;

    if let Some(kind) = query.kind.as_deref()
        && !KINDS.contains(&kind)
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{kind}` is not a file kind. Accepted: {}",
                KINDS.join(", ")
            ),
        ));
    }

    // Asking for the extracts by name is refused outright; asking for
    // everything simply does not include them. Both branches read the same
    // rule, so a caller who lacks `lead_export` can neither fetch nor
    // enumerate a workspace export through this listing.
    if let Some(kind) = query.kind.as_deref() {
        require_kind(&scoped, kind)?;
    }
    let may_read_extracts = scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)
        .is_ok();

    let fingerprint = filter_fingerprint(&[("kind", query.kind.as_deref().unwrap_or(""))]);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let cursor = pagination.cursor(sort, &fingerprint)?;
    let after = cursor.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|at| (at.with_timezone(&Utc), FileId::from_uuid(cursor.id)))
    });

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = file::list_page(
        &mut conn,
        scoped.tenant.workspace_id,
        query.kind.as_deref(),
        // Excluded in the query, not after it: filtering the fetched page would
        // also drop the `limit + 1` sentinel `has_more` is derived from, so a
        // page mostly made of exports would report "no more" and truncate the
        // caller's listing.
        if may_read_extracts {
            &[]
        } else {
            EXTRACT_KINDS
        },
        after,
        pagination.fetch_limit(),
    )
    .await?;

    let views: Vec<FileView> = rows.iter().map(FileView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.created_at.to_rfc3339())],
                view.id.as_uuid(),
            )
        },
    )?))
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /files
// ─────────────────────────────────────────────────────────────────────────────

/// What an upload returns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UploadResponse {
    /// The stored file.
    #[serde(flatten)]
    pub file: FileView,
    /// True when an identical file — same digest, same kind — was already
    /// stored and this upload reused it rather than writing a second copy.
    /// **Reported rather than hidden**: an operator who uploads the same CSV
    /// twice should see that the product noticed.
    pub deduplicated: bool,
}

/// Upload a file.
///
/// `multipart/form-data` with two parts: `kind` (text) and `file` (the bytes,
/// with a filename and a `Content-Type`). The declared type is verified against
/// the bytes; a mismatch is a `422` naming the field.
///
/// Deliberately **not** idempotent by header. The digest already does the job
/// structurally: an identical file uploaded twice reuses the stored row and
/// says so in `deduplicated`, which is a stronger guarantee than a 24-hour key
/// and needs nothing from the client.
#[utoipa::path(
    post,
    path = "/files",
    tag = "files",
    request_body(content = String, description = "multipart/form-data with `kind` and `file` parts", content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "The stored file", body = UploadResponse),
        (status = 403, description = "Your role does not permit uploading files"),
        (status = 413, description = "Larger than this instance accepts"),
        (status = 422, description = "A missing part, an unsupported kind or type, or bytes that do not match the declared type"),
    ),
)]
async fn upload_file(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    mut multipart: Multipart,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;

    let upload = read_upload(&mut multipart).await?;
    let (kind, content_type, bytes, filename) = (
        upload.kind,
        upload.content_type,
        upload.bytes,
        upload.filename,
    );
    let digest = Sha256::digest(&bytes).to_vec();
    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();

    // An identical file already stored is reused rather than written twice.
    // The difference between a weekly 40 MiB import costing one file and
    // costing fifty-two.
    {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        if let Some(existing) = file::find_by_digest(&mut conn, workspace, &kind, &digest).await? {
            return Ok((
                StatusCode::CREATED,
                Json(UploadResponse {
                    file: FileView::new(&existing),
                    deduplicated: true,
                }),
            )
                .into_response());
        }
    }

    let id = FileId::new();
    // Every component is server-minted: the configured root, a fixed segment,
    // the workspace uuid and the file uuid. Nothing the caller sent appears in
    // it, which is what makes a filename of `../../etc/passwd` a label rather
    // than a traversal.
    let directory = state
        .ctx
        .config()
        .storage
        .path
        .join("files")
        .join(workspace.as_uuid().to_string());
    let path = directory.join(id.as_uuid().to_string());

    tokio::fs::create_dir_all(&directory).await.map_err(|_| {
        ApiError::with_detail(
            ErrorCode::InternalError,
            "this instance could not open its storage directory for writing",
        )
    })?;
    // Bytes first, row second. A row with no bytes behind it is a broken
    // download that looks like a working file; bytes with no row are garbage
    // the retention sweeper collects, which is the survivable order.
    tokio::fs::write(&path, &bytes).await.map_err(|_| {
        ApiError::with_detail(
            ErrorCode::InternalError,
            "this instance could not write the uploaded file to storage",
        )
    })?;

    let record = NewFile {
        kind: kind.clone(),
        filename: stored_filename(filename.as_deref(), &content_type),
        content_type: content_type.clone(),
        byte_size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
        sha256: digest,
        storage_backend: "local".to_owned(),
        storage_key: path.to_string_lossy().into_owned(),
        uploaded_by_user_id: acting_person(scoped.principal()),
        expires_at: None,
    };

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = file::insert(&mut conn, workspace, id, &record, now).await?;

    Ok((
        StatusCode::CREATED,
        Json(UploadResponse {
            file: FileView::new(&row),
            deduplicated: false,
        }),
    )
        .into_response())
}

/// A validated upload: the parts, checked against the allow-lists and against
/// the bytes.
struct Upload {
    kind: String,
    content_type: String,
    filename: Option<String>,
    bytes: axum::body::Bytes,
}

/// Read the multipart body and validate every claim it makes.
///
/// Split out of the handler so the storage half stays readable, and because
/// every refusal in it is a rule worth reading in one place: the part must be
/// there, the kind must be one a person uploads, the declared type must be one
/// that kind allows, and the bytes must actually be that type.
async fn read_upload(multipart: &mut Multipart) -> Result<Upload, ApiError> {
    let mut kind: Option<String> = None;
    let mut filename: Option<String> = None;
    let mut declared: Option<String> = None;
    let mut bytes: Option<axum::body::Bytes> = None;

    while let Some(field) = multipart.next_field().await.map_err(|error| {
        ApiError::with_detail(
            ErrorCode::ValidationFailed,
            format!("the multipart body could not be read: {error}"),
        )
    })? {
        // The part's name borrows the field, and both arms below consume the
        // field to read it. Copying the name first is what lets the match own
        // the decision without holding a borrow across the read.
        let part = field.name().unwrap_or_default().to_owned();
        match part.as_str() {
            "kind" => {
                kind = Some(field.text().await.map_err(|_| {
                    ApiError::field("/kind", "invalid_type", "must be a text part")
                })?);
            }
            "file" => {
                filename = field.file_name().map(str::to_owned);
                declared = field.content_type().map(str::to_owned);
                bytes = Some(field.bytes().await.map_err(|_| {
                    // axum surfaces the body-limit rejection here, and a
                    // truncated read is indistinguishable from a too-large one
                    // from this side.
                    ApiError::with_detail(
                        ErrorCode::PayloadTooLarge,
                        format!(
                            "the file part could not be read in full; this instance accepts up \
                             to {MAX_UPLOAD} bytes per request"
                        ),
                    )
                })?);
            }
            // Ignored rather than refused: a browser form may carry a CSRF
            // token or a submit button, and failing the upload over one would
            // be needlessly brittle.
            _ => {}
        }
    }

    let kind = kind.ok_or_else(|| {
        ApiError::field("/kind", "required", "name the kind of file being uploaded")
    })?;
    let bytes = bytes.ok_or_else(|| {
        ApiError::field("/file", "required", "the request carried no `file` part")
    })?;
    if bytes.is_empty() {
        return Err(ApiError::field(
            "/file",
            "empty",
            "the file part carried no bytes",
        ));
    }

    let allowed = UPLOADABLE
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, types)| *types)
        .ok_or_else(|| {
            ApiError::field(
                "/kind",
                "invalid_enum_value",
                format!(
                    "`{kind}` is not a kind this endpoint accepts. Accepted: {}. `export`, \
                     `report` and `inbound_attachment` are written by the system and cannot be \
                     uploaded.",
                    UPLOADABLE
                        .iter()
                        .map(|(name, _)| *name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })?;

    let content_type = essence(declared.as_deref().unwrap_or("application/octet-stream"));
    if !allowed.contains(&content_type.as_str()) {
        return Err(ApiError::field(
            "/file",
            "unsupported_media_type",
            format!(
                "a `{kind}` may be {}; this part declared `{content_type}`",
                allowed.join(", ")
            ),
        ));
    }
    if !signature_matches(&content_type, &bytes) {
        return Err(ApiError::field(
            "/file",
            "content_type_mismatch",
            format!(
                "the bytes are not a `{content_type}`. The declared type is a claim and this \
                 instance checks it, because a blob served under the wrong type is how an upload \
                 becomes a script on the product's own origin."
            ),
        ));
    }

    Ok(Upload {
        kind,
        content_type,
        filename,
        bytes,
    })
}

/// The name to store, bounded and never empty.
///
/// The schema requires 1–255 characters. A part with no filename gets one
/// derived from its type rather than a placeholder that looks like a bug.
fn stored_filename(supplied: Option<&str>, content_type: &str) -> String {
    let cleaned = supplied.map(sanitize).unwrap_or_default();
    if cleaned.is_empty() {
        let extension = match content_type {
            "image/png" => "png",
            "image/jpeg" => "jpg",
            "image/gif" => "gif",
            "image/webp" => "webp",
            "application/pdf" => "pdf",
            "text/csv" => "csv",
            "application/zip" => "zip",
            _ => "bin",
        };
        format!("upload.{extension}")
    } else {
        cleaned
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// One file
// ─────────────────────────────────────────────────────────────────────────────

/// Read one row, or `404` — and refuse an extract the caller may not read.
///
/// The kind check lives here rather than in each handler because every route
/// that reaches a single file's row goes through this function, so a route
/// added later cannot forget it.
async fn load(state: &AppState, scoped: &Scoped, id: FileId) -> Result<FileRow, ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = file::find(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    require_kind(scoped, &row.kind)?;
    Ok(row)
}

/// Fetch a file's bytes.
///
/// Authenticated. design-api.md §4.26 specifies this route as returning the
/// binary; `GET /files/{id}/metadata` is the row, and `GET /files/{id}/link`
/// mints a credential-free URL for the cases that need one.
#[utoipa::path(
    get,
    path = "/files/{id}",
    tag = "files",
    params(("id" = String, Path, description = "The file id")),
    responses(
        (status = 200, description = "The bytes"),
        (status = 403, description = "Your role does not permit reading files"),
        (status = 404, description = "No such file in this workspace"),
        (status = 410, description = "The row is there and the bytes are not"),
    ),
)]
async fn get_file(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<FileId>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let row = load(&state, &scoped, id).await?;
    stream_row(&row).await
}

/// One file's metadata.
#[utoipa::path(
    get,
    path = "/files/{id}/metadata",
    tag = "files",
    params(("id" = String, Path, description = "The file id")),
    responses(
        (status = 200, description = "The row", body = FileView),
        (status = 403, description = "Your role does not permit reading files"),
        (status = 404, description = "No such file in this workspace"),
    ),
)]
async fn file_metadata(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<FileId>,
) -> Result<Json<FileView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let row = load(&state, &scoped, id).await?;
    Ok(Json(FileView::new(&row)))
}

/// A signed, expiring URL.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LinkResponse {
    /// Always `"file_link"`.
    pub object: &'static str,
    /// Where to fetch the bytes. Carries its own authorisation.
    pub url: String,
    /// When it stops working. **Not renewable in place** — mint another.
    pub expires_at: DateTime<Utc>,
}

/// Mint a signed link to a file.
///
/// The token is the authorisation: it names this one file, it expires, and it
/// is verified before any database access. It is **not** a capability to the
/// workspace — a leaked link exposes one blob until it expires, and nothing
/// else. It *names* the workspace, which is a different thing and is what lets
/// the download open a scope it can read the row under; see the module note.
#[utoipa::path(
    get,
    path = "/files/{id}/link",
    tag = "files",
    params(("id" = String, Path, description = "The file id")),
    responses(
        (status = 200, description = "A signed, expiring URL", body = LinkResponse),
        (status = 403, description = "Your role does not permit reading files"),
        (status = 404, description = "No such file in this workspace"),
        (status = 503, description = "This instance has no signing key loaded, so it will not mint an unsigned link"),
    ),
)]
async fn file_link(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<FileId>,
) -> Result<Json<LinkResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let row = load(&state, &scoped, id).await?;

    let now = state.ctx.now();
    let expires_at = row
        .expires_at
        .map_or(now + LINK_TTL, |sweep| (now + LINK_TTL).min(sweep));
    let keyring = state.ctx.keyring().ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::ServiceUnavailable,
            "this instance has no signing key loaded, so it cannot mint a link. An unsigned link \
             would be a public URL, which is not what was asked for.",
        )
    })?;
    // The workspace the download will re-open this row under, taken from the
    // row rather than from the request. `load` reached it through
    // `file::find(workspace, id)`, whose predicate is `workspace_id = $1`, so a
    // row with no workspace — an avatar, the one kind whose `workspace_id` is
    // null — is not reachable from this route at all. Refusing rather than
    // substituting the caller's workspace keeps that true if it ever changes: a
    // token naming a workspace the row is not in is a token that verifies and
    // then finds nothing, which is the same 410 wearing a signature.
    let workspace = row.workspace_id.ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::NotFound,
            "this file belongs to no workspace, and a signed link has to name one",
        )
    })?;
    let token = sign_link(keyring, workspace, row.id, expires_at).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::ServiceUnavailable,
            "this instance's keyring has no usable active version",
        )
    })?;

    Ok(Json(LinkResponse {
        object: "file_link",
        url: format!(
            "{}/api/v1/files/{}/download?token={token}",
            state.ctx.config().public_url_base(),
            row.id.as_uuid()
        ),
        expires_at,
    }))
}

/// The token on a download URL.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DownloadQuery {
    /// The signed token from `GET /files/{id}/link`.
    pub token: Option<String>,
}

/// Fetch a file with a signed token and no credential.
///
/// Every failure mode — missing, malformed, forged, expired, unknown, deleted —
/// returns the same `410`. Telling a caller with no valid token whether a file
/// exists is an enumeration oracle, and one informative branch is all it takes
/// to build one.
#[utoipa::path(
    get,
    path = "/files/{id}/download",
    tag = "files",
    params(("id" = String, Path, description = "The file id"), DownloadQuery),
    responses(
        (status = 200, description = "The bytes"),
        (status = 410, description = "The token is missing, forged, expired, or names no file"),
    ),
)]
async fn download_file(
    State(state): State<AppState>,
    Path(id): Path<FileId>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    // One refusal for every reason, assembled once, so no later edit can make
    // one branch more informative than another.
    let gone = || {
        ApiError::with_detail(
            ErrorCode::ExportExpired,
            "this link is not one this instance issued, or it has expired",
        )
    };

    let token = query.token.ok_or_else(gone)?;
    // Before the database: a scanner hammering this path costs one HKDF and one
    // HMAC and never a connection.
    let claim = verify_link(
        state.ctx.keyring().map(std::convert::AsRef::as_ref),
        &token,
        state.ctx.now(),
    )
    .map_err(|()| gone())?;
    // The token names a file and so does the path. They must agree, or a valid
    // token for one blob would fetch another.
    if claim.file != id {
        return Err(gone());
    }

    // The token is the authorisation: there is no caller identity here, and the
    // MAC verified above is what makes the read safe. The order of those two
    // steps is the whole guarantee.
    //
    // What the *scope* is for is a separate question, and the comment that used
    // to sit here got it backwards. It said the read runs under the system
    // scope because "row-level security would otherwise return nothing".
    // `file_tenant_or_avatar` (0020) is `workspace_id = tp_current_workspace()
    // or (workspace_id is null and uploaded_by_user_id = tp_current_user())`,
    // and `WorkspaceScope::system()` leaves **both** of those GUCs empty — so a
    // bare system scope is the scope under which the row is invisible, not the
    // one that reveals it. Measured on a clean 100-migration database with the
    // row seeded as the owner: owner 1, non-superuser member of `outhey_app`
    // 0. The system scope never made this work; `rolbypassrls` on the shipped
    // superuser connection did, by skipping policies entirely (#69).
    //
    // So the workspace comes out of the token, which this instance signed, and
    // the row is read under `system_for(that workspace)` — where the ordinary
    // tenant arm of the policy admits it. Adding a `tp_is_system()` arm to
    // `file` would also have worked and is the wrong trade: it would let any
    // system-scoped connection in the process read every tenant's files.
    let row = if let Some(workspace) = claim.workspace {
        let scope = tp_db::WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(state.ctx.pool()).await.map_err(|_| gone())?;
        // Workspace-scoped in the predicate as well as in the scope. The MAC
        // already binds the workspace to the file, so this cannot fail for a
        // token this instance minted — it is here so that the statement is
        // still tenant-scoped on a connection that *can* bypass RLS, which is
        // exactly the deployment we have today.
        file::find(&mut conn, workspace, id)
            .await
            .map_err(|_| gone())?
    } else {
        // A v1 token: minted before the workspace was in the MAC, still inside
        // its six-hour window. There is nothing to descend into — a file id and
        // a MAC is all the caller has — so this is the pre-existing unscoped
        // read, unchanged, and it works exactly as well as it did before this
        // change and no better: on today's superuser deployment it serves the
        // bytes, and on a deployment hardened per #69 it answers 410, which is
        // what it already answered. Delete this arm, and `file::find_signed`
        // with it, once no v1 token can still be inside `LINK_TTL`.
        let scope = tp_db::WorkspaceScope::system();
        let mut conn = scope.acquire(state.ctx.pool()).await.map_err(|_| gone())?;
        file::find_signed(&mut conn, id).await.map_err(|_| gone())?
    }
    .ok_or_else(gone)?;

    if row.expires_at.is_some_and(|at| at <= state.ctx.now()) {
        return Err(gone());
    }
    stream_row(&row).await
}

/// Serve a row's bytes.
async fn stream_row(row: &FileRow) -> Result<Response, ApiError> {
    if row.storage_backend != "local" {
        return Err(ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "this file is on an object store and this build serves only local storage",
        ));
    }
    let file = tokio::fs::File::open(&row.storage_key).await.map_err(|_| {
        // The row says the bytes are there and they are not. That is an
        // instance problem, and the path is never echoed to the caller.
        ApiError::with_detail(
            ErrorCode::ExportExpired,
            "this file's bytes are no longer on this instance",
        )
    })?;

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, row.content_type.clone()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", sanitize(&row.filename)),
            ),
            (header::CONTENT_LENGTH, row.byte_size.to_string()),
            // Belt and braces beside the signature check on upload: even a
            // correctly typed blob is never sniffed into something executable.
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        Body::from_stream(chunks(file)),
    )
        .into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// Retention and deletion
// ─────────────────────────────────────────────────────────────────────────────

/// `PATCH /files/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchFileRequest {
    /// When the sweeper may remove this file. Ignored when `clear_expiry` is
    /// true.
    pub expires_at: Option<DateTime<Utc>>,
    /// Clear the expiry entirely, which means "keep until something deletes
    /// it".
    ///
    /// A separate flag rather than a `null` in `expires_at`, because JSON
    /// cannot distinguish "field absent" from "field set to null" without a
    /// double-option, and a partial update that cannot tell those apart clears
    /// a field every time the client omits it.
    pub clear_expiry: Option<bool>,
}

impl tp_domain::error::Validate for PatchFileRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        // An expiry in the past is legitimate: it is how an operator says
        // "sweep this on the next pass" without waiting for a window. Asking
        // for both at once is not, because the two answers differ and silently
        // picking one would be a guess.
        if self.clear_expiry == Some(true) && self.expires_at.is_some() {
            errors.push(tp_domain::error::FieldError::new(
                "/clear_expiry",
                "conflicting_parameters",
                "supply either `expires_at` or `clear_expiry`, not both",
            ));
        }
        errors.into_result()
    }
}

/// Change a file's retention.
///
/// The one retention control an operator has over a stored blob. Setting an
/// expiry in the past is allowed and means "sweep it on the next pass"; it is
/// **not** the same as `DELETE`, which refuses when the file is in use.
#[utoipa::path(
    patch,
    path = "/files/{id}",
    tag = "files",
    params(("id" = String, Path, description = "The file id")),
    request_body = PatchFileRequest,
    responses(
        (status = 200, description = "The updated row", body = FileView),
        (status = 403, description = "Your role does not permit writing files"),
        (status = 404, description = "No such file in this workspace"),
    ),
)]
async fn patch_file(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<FileId>,
    ReqJson(body): ReqJson<PatchFileRequest>,
) -> Result<Json<FileView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;

    // Read first, so the kind is known before the expiry moves. Re-dating an
    // export is how a caller with only `inbox_write` would have the retention
    // sweeper destroy — or indefinitely preserve — a bulk extract they may not
    // read; `load` refuses that.
    let existing = load(&state, &scoped, id).await?;

    let expires_at = if body.clear_expiry == Some(true) {
        None
    } else if let Some(at) = body.expires_at {
        Some(at)
    } else {
        // Nothing to change. Returning the row is more useful than a `422` for
        // a body that is merely empty.
        return Ok(Json(FileView::new(&existing)));
    };

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = file::set_expiry(&mut conn, scoped.tenant.workspace_id, id, expires_at)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(FileView::new(&row)))
}

/// Delete a file.
///
/// Soft: the row is marked and the retention sweeper removes the bytes. That is
/// what makes deletion survivable when storage is briefly unreachable — a hard
/// delete that fails halfway leaves a row pointing at nothing, or bytes nothing
/// points at.
///
/// **`409` when the file is in use.** A logo a workspace is branding with, an
/// attachment on a sequence variant, a file a scheduled message will send:
/// deleting one silently would break a send that is already planned, so the
/// refusal names what is holding it.
#[utoipa::path(
    delete,
    path = "/files/{id}",
    tag = "files",
    params(("id" = String, Path, description = "The file id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Your role does not permit writing files"),
        (status = 404, description = "No such file in this workspace"),
        (status = 409, description = "Something still references this file"),
    ),
)]
async fn delete_file(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<FileId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;

    // Same rule as the read: deleting an export is not something `inbox_write`
    // alone may do, and `load` is where that is decided.
    load(&state, &scoped, id).await?;

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let workspace = scoped.tenant.workspace_id;
    let holders = file::references(&mut conn, workspace, id).await?;
    if !holders.is_empty() {
        return Err(ApiError::with_detail(
            ErrorCode::ResourceInUse,
            format!(
                "this file is still referenced by: {}. Detach it there first — deleting it here \
                 would break something that is already configured to use it.",
                holders.join(", ")
            ),
        ));
    }

    if file::soft_delete(&mut conn, workspace, id, state.ctx.now()).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Link tokens
// ─────────────────────────────────────────────────────────────────────────────

/// Derive the link-signing key for one master key version.
fn link_key(keyring: &Keyring, version: KeyVersion) -> Option<[u8; 32]> {
    let mut key = [0_u8; 32];
    keyring
        .master(version)
        .ok()?
        .derive_bytes(LINK_KEY_LABEL, &mut key)
        .ok()?;
    Some(key)
}

/// What a verified link token asserts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinkClaim {
    /// The one file it authorises.
    file: FileId,
    /// The workspace that file is in, when the token says so.
    ///
    /// `None` means a **v1** token, minted before the workspace was part of the
    /// signed payload. It is not "any workspace" and must never be treated as
    /// one — [`download_file`] takes a different, narrower path for it.
    workspace: Option<WorkspaceId>,
}

/// HMAC-SHA256 over the token's fields.
///
/// Fixed-width, unambiguously separated: each uuid as its sixteen raw bytes and
/// the expiry as eight big-endian bytes. A `format!` with a separator would be
/// forgeable by any value that could contain the separator.
///
/// `workspace` selects the format as well as contributing to the tag: `Some` is
/// a v2 message under [`LINK_MAC_CONTEXT_V2`], `None` the legacy v1 message
/// under [`LINK_MAC_CONTEXT`]. One function rather than two so the two messages
/// cannot drift apart, and a domain separator each so they cannot be confused
/// for one another.
fn mac(key: &[u8; 32], workspace: Option<WorkspaceId>, id: FileId, expires_at: i64) -> Vec<u8> {
    use hmac::Mac as _;
    use hmac::digest::KeyInit as _;
    type HmacSha256 = hmac::Hmac<Sha256>;

    // A 32-byte key is unconditionally valid for HMAC, so the error arm is
    // unreachable; `map_or_else` keeps that promise without an `expect`, and an
    // empty tag is treated as a minting failure by the caller rather than
    // becoming a forgeable constant.
    HmacSha256::new_from_slice(key).map_or_else(
        |_| Vec::new(),
        |mut hmac| {
            match workspace {
                Some(workspace) => {
                    hmac.update(LINK_MAC_CONTEXT_V2);
                    hmac.update(workspace.as_uuid().as_bytes());
                }
                None => hmac.update(LINK_MAC_CONTEXT),
            }
            hmac.update(id.as_uuid().as_bytes());
            hmac.update(&expires_at.to_be_bytes());
            hmac.finalize().into_bytes().to_vec()
        },
    )
}

/// Mint a signed link token.
///
/// Always a **v2** body. The workspace is in it because the download endpoint
/// has to open a scope *before* it can read the row — see [`download_file`] —
/// and the only workspace it can safely use is one this instance signed.
fn sign_link(
    keyring: &Keyring,
    workspace: WorkspaceId,
    id: FileId,
    expires_at: DateTime<Utc>,
) -> Option<String> {
    let version = keyring.active();
    let key = link_key(keyring, version)?;
    let unix = expires_at.timestamp();
    let signature = mac(&key, Some(workspace), id, unix);
    if signature.is_empty() {
        return None;
    }
    // The file id travels inside the token as well as in the path: a token
    // whose subject comes only from the URL authorises whatever the URL says.
    // The workspace travels with it for the same reason — a workspace taken
    // from anywhere the caller can edit is a workspace the caller chose.
    let body = format!(
        "2.{}.{}.{}.{unix}.{}",
        version.key_id(),
        workspace.as_uuid().simple(),
        id.as_uuid().simple(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature)
    );
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body))
}

/// Verify a link token, returning what it names.
///
/// `Err(())` for every failure, deliberately without a reason: the caller must
/// render them identically and an error type with variants invites a branch
/// that does not.
///
/// # Two formats, one parser
///
/// ```text
/// v1: 1.<key id>.<file>.<expiry>.<mac>              (verified, never minted)
/// v2: 2.<key id>.<workspace>.<file>.<expiry>.<mac>  (minted and verified)
/// ```
///
/// v1 is still accepted because a link minted the minute before a deploy is
/// valid for [`LINK_TTL`] after it, and refusing it would break every
/// outstanding URL at the moment of the upgrade for no security gain — the MAC
/// is the same strength either way. The version leads the body and the arity
/// follows from it, so there is exactly one place that decides which shape a
/// token is, and a v1 tag cannot satisfy a v2 verification (different domain
/// separator, different message length).
///
/// **This arm can be deleted once no v1 link can still be inside its window** —
/// [`LINK_TTL`] after the deploy that shipped v2, six hours as it stands.
fn verify_link(
    keyring: Option<&Keyring>,
    token: &str,
    now: DateTime<Utc>,
) -> Result<LinkClaim, ()> {
    let keyring = keyring.ok_or(())?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| ())?;
    let body = String::from_utf8(decoded).map_err(|_| ())?;
    let parts: Vec<&str> = body.split('.').collect();
    let (workspace, key_id, file, unix, signature) = match parts.as_slice() {
        ["1", key_id, file, unix, signature] => (None, key_id, file, unix, signature),
        ["2", key_id, workspace, file, unix, signature] => {
            let workspace = uuid::Uuid::parse_str(workspace)
                .map(WorkspaceId::from_uuid)
                .map_err(|_| ())?;
            (Some(workspace), key_id, file, unix, signature)
        }
        _ => return Err(()),
    };

    let version = KeyVersion::parse_key_id(key_id).map_err(|_| ())?;
    let id = uuid::Uuid::parse_str(file)
        .map(FileId::from_uuid)
        .map_err(|_| ())?;
    let unix: i64 = unix.parse().map_err(|_| ())?;
    let presented = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| ())?;

    // An unknown key version is a signature failure and not its own answer:
    // "that key version does not exist here" fingerprints the instance's
    // rotation history.
    let key = link_key(keyring, version).ok_or(())?;
    let expected = mac(&key, workspace, id, unix);
    if expected.is_empty() || presented.len() != expected.len() {
        return Err(());
    }
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        presented.as_slice(),
        expected.as_slice(),
    )) {
        return Err(());
    }
    if DateTime::from_timestamp(unix, 0).is_none_or(|at| at <= now) {
        return Err(());
    }
    Ok(LinkClaim {
        file: id,
        workspace,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// How much of a file is held in memory at once while it streams.
const CHUNK: usize = 64 * 1024;

/// Stream a file in bounded chunks.
fn chunks(
    file: tokio::fs::File,
) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(Some(file), |state| async move {
        let mut file = state?;
        let mut buffer = vec![0_u8; CHUNK];
        match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok(bytes::Bytes::from(buffer)), Some(file)))
            }
            Err(error) => Some((Err(error), None)),
        }
    })
}

/// Keep a filename to characters that cannot break out of a header or name a
/// parent directory.
///
/// Applied on the way **in** (what is stored) and again on the way **out**
/// (what the header says), because the two are separated by a database and a
/// migration could put anything in between.
fn sanitize(filename: &str) -> String {
    let cleaned: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .take(200)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        String::new()
    } else {
        trimmed.to_owned()
    }
}

/// The person who uploaded this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and `file.uploaded_by_user_id` is `references app_user(id)`
/// (`migrations/0020_platform_file.sql:23`, "set for user-visible uploads; NULL
/// for files the system wrote"). Filling it from the credential would put a
/// named person on bytes they never saw — an attachment, an import CSV, an
/// export archive — and after the fact that row is indistinguishable from their
/// having uploaded it themselves.
///
/// # This one is rendered
///
/// [`FileView::uploaded_by_user_id`] is serialised on every file route, so the
/// null reaches a screen. **"Unknown" is the honest rendering**; a blank cell
/// beside "Uploaded by" reads as "nobody uploaded this", which is not what
/// happened. The `web/` app in this repository renders no "uploaded by" control
/// today — the field is exposed by the API and unused by the first-party UI —
/// so the note lives on the schema field, where an API consumer building that
/// column will read it.
///
/// # What the null does not cost
///
/// Nothing that is recoverable elsewhere. `file` has no `actor_kind` column, so
/// the credential is attributable through the audit log, which records the
/// credential and its owner. The RLS policy on this table reads
/// `uploaded_by_user_id` only on the `workspace_id is null` branch, which is
/// avatars; every row this module inserts carries `scoped.tenant.workspace_id`,
/// so a null uploader cannot hide a row from the workspace that owns it.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

/// Lowercase hex, so a digest can be compared against `sha256sum` output.
fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        reason = "a test assertion must fail loudly"
    )]

    use super::*;

    fn keyring() -> Keyring {
        Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("a 32-byte test key")
    }

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn a_key_uploads_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `file.uploaded_by_user_id` claims — and it
        // is claimed on a screen, because `FileView` serialises it.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right to be"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so `uploaded_by_user_id` stays null and renders Unknown"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually uploaded"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn the_upload_handler_names_no_person_it_did_not_see() {
        // Checked against the source, like the kind gate above: the failure
        // mode is somebody restoring `scoped.principal().user_id()` here, which
        // compiles and type-checks and quietly starts naming minters again.
        let source = include_str!("files.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("the module has a shipping half");
        assert!(
            source.contains("uploaded_by_user_id: acting_person(scoped.principal()),"),
            "the upload must fill `uploaded_by_user_id` through `acting_person`"
        );
        // Split so this assertion's own source line does not match the
        // literal it looks for: `tests/attribution_actor_inventory.rs` scans
        // `v1/` for that exact text, and a guard that registers itself as the
        // thing it guards against is noise in the census.
        let credential_owner = concat!(".user_", "id()");
        assert_eq!(
            source.matches(credential_owner).count(),
            0,
            "no shipping line in this module may read the credential's owner into a person column"
        );
    }

    #[test]
    fn a_bulk_extract_needs_more_than_the_viewer_permission_that_reads_an_attachment() {
        use tp_domain::auth::{Role, allows};

        // The bug this pins: `file` holds both a workspace logo and the zip the
        // `export.workspace` handler writes, which is every lead, message and
        // reply the workspace has. Every read route here gates on `inbox_read`
        // and every write route on `inbox_write` — and both are held by
        // **viewer**, the "VA access" role. `lead_export`, which `POST /exports`
        // and the export download demand, is not. Without the extra check a
        // viewer could `GET /files?kind=export` and then `GET /files/{id}` for
        // the whole workspace, or mint a credential-free link to it.
        assert!(allows(Role::Viewer, Permission::InboxRead));
        assert!(allows(Role::Viewer, Permission::InboxWrite));
        assert!(
            !allows(Role::Viewer, Permission::LeadExport),
            "if a viewer ever holds lead_export this whole gate is decoration and the \
             permission matrix is the thing to argue with"
        );

        // Named literally, not iterated out of EXTRACT_KINDS: a loop over the
        // constant passes trivially if somebody empties it, which is the exact
        // edit that reopens the hole.
        for kind in ["export", "report"] {
            assert_eq!(
                extra_permission(kind),
                Some(Permission::LeadExport),
                "`{kind}` is a bulk extract and must not be readable on inbox_read alone"
            );
            assert!(
                KINDS.contains(&kind),
                "`{kind}` is gated but not listable, so the constant has drifted from the schema"
            );
        }
        assert_eq!(
            EXTRACT_KINDS.len(),
            2,
            "a kind added to EXTRACT_KINDS needs its own assertion above, and a kind removed \
             from it is a hole reopened"
        );
        // The ordinary kinds are unchanged: gating them would break the inbox.
        for kind in ["logo", "favicon", "attachment", "import_source", "avatar"] {
            assert_eq!(
                extra_permission(kind),
                None,
                "`{kind}` is ordinary workspace content and inbox_read is the right bar"
            );
        }
    }

    #[test]
    fn every_single_file_route_reaches_its_row_through_the_gate() {
        // `load` is where the kind check lives, so a route that reads or writes
        // one file **as an authenticated caller** must go through it. Checked
        // against the source because the failure mode is a later handler
        // calling `file::find` directly and quietly reopening the hole.
        //
        // Only the shipping half: this module's own test bodies quote the
        // fragments below, and counting those would make the assertion mean
        // nothing.
        let source = include_str!("files.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("the module has a shipping half");
        assert!(
            source.contains("require_kind(scoped, &row.kind)?;"),
            "load() must apply the kind gate"
        );

        // Two readers by id, and both are named. The second is
        // `download_file`, which presents **no credential** — there is no
        // `Scoped`, so `require_kind` would have no principal to check a
        // permission against — and it needs none: the only way to hold its
        // token is to have been handed a link by `file_link`, which reads
        // through `load` and has therefore already paid the `lead_export`
        // check. That read used to be the unscoped `file::find_signed` and did
        // not show up in this count at all; task #75 moved it to a
        // workspace-scoped `file::find` so the row is visible to the
        // application role, which is why there are two.
        //
        // The count alone would go stale the day somebody adds a third, and
        // naming alone would not notice a fourth. Both are asserted.
        let direct = source.matches("file::find(&mut conn").count();
        assert_eq!(
            direct, 2,
            "exactly two call sites may read a file row by id: `load`, which applies the \
             kind gate, and the credential-free `download_file`, whose authorisation is a \
             MAC that could only have been minted through `load`. A third would be a route \
             that skipped the lead_export check"
        );
        for (handler, call) in [
            (
                "async fn load",
                "file::find(&mut conn, scoped.tenant.workspace_id, id)",
            ),
            (
                "async fn download_file",
                "file::find(&mut conn, workspace, id)",
            ),
        ] {
            let body = source
                .split(handler)
                .nth(1)
                .expect("the handler is present");
            assert!(
                body.contains(call),
                "the two `file::find` call sites must be `load` and `download_file`; \
                 `{handler}` no longer contains `{call}`, so one of them has moved \
                 somewhere this test is not looking"
            );
        }

        // Every authenticated single-file route, not only the two that write.
        // A `get_file` rewritten to read directly would serve an export to a
        // viewer, and the count above cannot tell that apart from a legitimate
        // second site on its own.
        for handler in [
            "async fn get_file",
            "async fn file_metadata",
            "async fn file_link",
            "async fn patch_file",
            "async fn delete_file",
        ] {
            let body = source
                .split(handler)
                .nth(1)
                .expect("the handler is present");
            // By `chars`, not by bytes: the section rules in this file are box
            // drawing, and cutting at 1,400 *bytes* lands inside one of them —
            // so the test panics on a char boundary instead of reporting the
            // property, which is a red that teaches nothing.
            let head: String = body.chars().take(1400).collect();
            assert!(
                head.contains("load(&state, &scoped, id)"),
                "{handler} must read the row through load(), so an export cannot be read, \
                 linked, re-dated or removed without the lead_export check"
            );
        }
    }

    #[test]
    fn a_filename_cannot_carry_a_traversal_or_a_header_break() {
        assert_eq!(sanitize("report.csv"), "report.csv");
        assert_eq!(sanitize("../../etc/passwd"), "....etcpasswd");
        assert_eq!(sanitize(".."), "", "a name that is only dots is not a name");
        assert_eq!(sanitize("   "), "");

        // The interior space survives, and should. `Content-Disposition` carries
        // the name **quoted**, so a space cannot break the header, and stripping
        // it would mangle every ordinary name like `Q3 leads.csv`. What has to go
        // is CR, LF and the quote itself — checked below.
        assert_eq!(sanitize("a\r\nSet-Cookie: x=1"), "aSet-Cookie x1");
        assert_eq!(sanitize("Q3 leads.csv"), "Q3 leads.csv");

        // The characters that would actually escape `filename="…"`. A quote would
        // close it early and let the rest of the name be read as parameters; CR
        // and LF would end the header line entirely.
        assert_eq!(
            sanitize("a\".csv"),
            "a.csv",
            "a double quote must never survive into a quoted header value"
        );
        assert_eq!(sanitize("a\\b.csv"), "ab.csv", "no escape character either");
        for name in ["a\rb", "a\nb", "a\r\nb", "a\u{0}b"] {
            let out = sanitize(name);
            assert!(
                !out.contains(['\r', '\n', '"', '\\', '\u{0}']),
                "{name:?} sanitised to {out:?}, which can still break the header"
            );
        }
    }

    #[test]
    fn a_part_with_no_usable_name_gets_one_from_its_type() {
        assert_eq!(stored_filename(None, "image/png"), "upload.png");
        assert_eq!(stored_filename(Some("../.."), "text/csv"), "upload.csv");
        assert_eq!(
            stored_filename(Some("leads.csv"), "text/csv"),
            "leads.csv",
            "a usable name is kept"
        );
    }

    #[test]
    fn a_declared_type_is_checked_against_the_bytes() {
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00];
        assert!(signature_matches("image/png", &png));
        assert!(
            !signature_matches("image/png", b"<html><script>alert(1)</script>"),
            "an HTML page declaring itself a PNG is exactly the upload this check exists for"
        );
        assert!(signature_matches("application/pdf", b"%PDF-1.7\n"));
        assert!(!signature_matches("application/pdf", b"not a pdf"));
        assert!(signature_matches(
            "text/csv",
            "email,name\na@b.c,A\n".as_bytes()
        ));
        assert!(
            !signature_matches("text/csv", &[0xff, 0xfe, 0x00]),
            "bytes that are not UTF-8 are not a CSV this importer can read"
        );
    }

    #[test]
    fn svg_is_not_an_image_this_endpoint_accepts() {
        // An SVG is a script container. Served from the product's own origin it
        // runs with the product's cookies.
        assert!(!IMAGE_TYPES.contains(&"image/svg+xml"));
        assert!(!signature_matches("image/svg+xml", b"<svg/>"));
    }

    #[test]
    fn only_the_kinds_a_person_uploads_are_uploadable() {
        let names: Vec<&str> = UPLOADABLE.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            vec!["logo", "favicon", "attachment", "import_source"]
        );
        for system_written in ["export", "report", "inbound_attachment", "avatar"] {
            assert!(
                !names.contains(&system_written),
                "{system_written} is written by the system; accepting an upload of one would let \
                 a caller forge an artefact the product presents as its own output"
            );
        }
    }

    #[test]
    fn a_media_type_with_parameters_is_compared_by_its_essence() {
        assert_eq!(essence("text/csv; charset=utf-8"), "text/csv");
        assert_eq!(essence("TEXT/CSV"), "text/csv");
        assert_eq!(essence("  image/png  "), "image/png");
    }

    #[test]
    fn a_link_round_trips_and_names_exactly_one_file_in_one_workspace() {
        let keyring = keyring();
        let id = FileId::new();
        let workspace = WorkspaceId::new();
        let now = Utc::now();
        let token = sign_link(&keyring, workspace, id, now + Duration::hours(1)).expect("mints");
        assert_eq!(
            verify_link(Some(&keyring), &token, now),
            Ok(LinkClaim {
                file: id,
                workspace: Some(workspace),
            }),
            "the download endpoint opens `system_for(claim.workspace)` before it reads the \
             row, so the workspace has to survive the round trip intact"
        );
    }

    /// The workspace must be **inside** the MAC, not merely beside it.
    ///
    /// A token whose workspace field is decorative would verify after being
    /// edited, and the endpoint would then open a scope the caller chose — the
    /// entire point of the change. Editing the field in place keeps the body's
    /// shape and every other field identical, so a pass here means the MAC
    /// covered it.
    #[test]
    fn the_workspace_cannot_be_edited_out_of_a_link() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let keyring = keyring();
        let id = FileId::new();
        let mine = WorkspaceId::new();
        let theirs = WorkspaceId::new();
        let now = Utc::now();
        let token = sign_link(&keyring, mine, id, now + Duration::hours(1)).expect("mints");

        let body = String::from_utf8(URL_SAFE_NO_PAD.decode(&token).expect("base64"))
            .expect("the body is text");
        let swapped = body.replace(
            &mine.as_uuid().simple().to_string(),
            &theirs.as_uuid().simple().to_string(),
        );
        assert_ne!(swapped, body, "the substitution must actually change it");
        let swapped = URL_SAFE_NO_PAD.encode(swapped);

        assert!(
            verify_link(Some(&keyring), &swapped, now).is_err(),
            "a token re-pointed at another workspace must not verify, or the signed link \
             becomes a way to have the server open a scope on a tenant the minter never \
             had access to"
        );
    }

    /// A v1 link — no workspace in the body — still verifies.
    ///
    /// Minted here by hand, because nothing mints v1 any more. A link handed
    /// out the minute before a deploy is valid for `LINK_TTL` after it, and
    /// refusing it would break every outstanding URL at the upgrade.
    #[test]
    fn a_v1_link_still_verifies_and_names_no_workspace() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let keyring = keyring();
        let id = FileId::new();
        let now = Utc::now();
        let unix = (now + Duration::hours(1)).timestamp();
        let version = keyring.active();
        let key = link_key(&keyring, version).expect("a key");
        let body = format!(
            "1.{}.{}.{unix}.{}",
            version.key_id(),
            id.as_uuid().simple(),
            URL_SAFE_NO_PAD.encode(mac(&key, None, id, unix))
        );
        let token = URL_SAFE_NO_PAD.encode(body);

        assert_eq!(
            verify_link(Some(&keyring), &token, now),
            Ok(LinkClaim {
                file: id,
                workspace: None,
            }),
            "an outstanding v1 link must keep working across the deploy that adds v2"
        );
    }

    /// v1 and v2 are separate messages under separate domain separators.
    ///
    /// Both formats are accepted by one parser, so the only thing keeping a tag
    /// minted for one shape from being presented as the other is that the MAC
    /// inputs differ. Checked directly rather than inferred.
    #[test]
    fn a_v1_tag_and_a_v2_tag_are_never_the_same_bytes() {
        let keyring = keyring();
        let id = FileId::new();
        let workspace = WorkspaceId::new();
        let unix = Utc::now().timestamp();
        let key = link_key(&keyring, keyring.active()).expect("a key");
        assert_ne!(
            mac(&key, None, id, unix),
            mac(&key, Some(workspace), id, unix),
            "the two formats must not share a tag"
        );
        assert_ne!(LINK_MAC_CONTEXT, LINK_MAC_CONTEXT_V2);
    }

    #[test]
    fn a_forged_expired_or_malformed_link_is_refused_identically() {
        let keyring = keyring();
        let id = FileId::new();
        let workspace = WorkspaceId::new();
        let now = Utc::now();

        let expired =
            sign_link(&keyring, workspace, id, now - Duration::seconds(1)).expect("mints");
        assert!(verify_link(Some(&keyring), &expired, now).is_err());

        let valid = sign_link(&keyring, workspace, id, now + Duration::hours(1)).expect("mints");
        // The replacement character must differ from the one being replaced, or
        // this is not a tampered token at all. Pushing a fixed `'A'` looks like
        // a forgery and is a no-op roughly one time in sixty-four — whenever the
        // signature happens to end in `A` — so the assertion below would fail at
        // random on a token that was never modified, and a reader chasing the
        // red would go looking for a bug in `verify_link` that is not there.
        let mut tampered = valid.clone();
        let last = tampered.pop().expect("a signed link is never empty");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert_ne!(
            tampered, valid,
            "the forgery must actually change the token, or the next assertion proves nothing"
        );
        assert!(verify_link(Some(&keyring), &tampered, now).is_err());

        assert!(verify_link(Some(&keyring), "", now).is_err());
        assert!(verify_link(Some(&keyring), "not-a-token", now).is_err());
        assert!(
            verify_link(None, &valid, now).is_err(),
            "an instance with no keyring verifies nothing rather than trusting the token"
        );
    }

    #[test]
    fn a_token_for_one_file_does_not_verify_as_another() {
        let keyring = keyring();
        let now = Utc::now();
        let workspace = WorkspaceId::new();
        let one = FileId::new();
        let other = FileId::new();
        let token = sign_link(&keyring, workspace, one, now + Duration::hours(1)).expect("mints");
        let claim = verify_link(Some(&keyring), &token, now).expect("verifies");
        assert_eq!(claim.file, one);
        assert_ne!(claim.file, other);
    }

    #[test]
    fn a_digest_renders_as_lowercase_hex() {
        assert_eq!(hex_digest(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex_digest(&[]), "");
    }
}
