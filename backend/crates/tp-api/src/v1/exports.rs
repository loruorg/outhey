//! `exports` endpoints — the full-fidelity workspace export and its signed
//! download.
//!
//! # Why every one of these is asynchronous
//!
//! design-api.md §1: *"Exports are always asynchronous → a job whose result is a
//! signed download URL. No endpoint streams an unbounded export inline."* A
//! workspace export at the Scale tier is 250 000 leads and several million
//! message rows. There is no timeout under which that is a response.
//!
//! So `POST /exports` returns `202` with a job, `GET /exports/{id}` returns the
//! job with its progress and — once finished — a `download_url`, and the bytes
//! come from `GET /exports/{id}/download?token=…`.
//!
//! # Why the download endpoint takes no credential
//!
//! Because the point of a signed URL is that it can be handed to a colleague, a
//! migration script or a `curl` with no cookie jar. The authorisation is the
//! MAC: it names the export, it expires in seven days, and it is verified
//! **before any database access**, so a scanner costs one HKDF and one HMAC and
//! never a query (design-api.md §6.1 rule 1).
//!
//! Every refusal — forged, malformed, expired, unknown — renders as the same
//! `410 export_expired`. Distinguishing them would answer "does this export
//! exist?" for somebody holding no valid token.
//!
//! # A note on the URL
//!
//! design-api.md §6.4 reserves `GET /d/{token}` for this, served from the public
//! router. That module (`public/download.rs`) is not one this package owns, so
//! the download lives under `/api/v1/exports/{id}/download` — same MAC, same
//! expiry, same unauthenticated shape. Moving it later is a redirect, not a
//! redesign.

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use chrono::{DateTime, Utc};
use tp_app::jobs::export::{self, ExportPayload, ExportResult, JOB_KIND, Progress, include_groups};
use tp_app::services::identity::Principal;
use tp_db::queue::JobRow;
use tp_db::queue::enqueue::Enqueue;
use tp_db::queue::inspect::{self, JobFilter};
use tp_domain::auth::Permission;
use tp_domain::ids::{JobId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::Idempotent;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_exports, create_export))
        .routes(routes!(get_export))
        .routes(routes!(download_export))
}

/// An export, as the API renders it.
///
/// Backed by the `job` row: an export **is** a job, which is why `POST` returns
/// `202` and why there is no second id space to keep in step with the first.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ExportView {
    /// Always `"export"`.
    pub object: &'static str,
    /// The job id, which is also the export id.
    #[schema(value_type = String, format = Uuid)]
    pub id: JobId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `queued` | `running` | `succeeded` | `failed` | …
    pub status: String,
    /// How far along, while it runs.
    #[schema(value_type = Object)]
    pub progress: Option<Progress>,
    /// Where to fetch it, once it has finished.
    pub download_url: Option<String>,
    /// When that URL stops working.
    pub expires_at: Option<DateTime<Utc>>,
    /// Archive size in bytes.
    pub byte_size: Option<i64>,
    /// Hex digest of the archive, so a download can be verified.
    pub sha256: Option<String>,
    /// Requested.
    pub created_at: DateTime<Utc>,
    /// Finished, when it has.
    pub finished_at: Option<DateTime<Utc>>,
}

impl ExportView {
    fn new(row: &JobRow, workspace: WorkspaceId) -> Self {
        let result = row.result.clone().unwrap_or(serde_json::Value::Null);
        let finished: Option<ExportResult> = serde_json::from_value(result.clone()).ok();
        let progress: Option<Progress> = result
            .get("progress")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok());
        Self {
            object: "export",
            id: row.id,
            workspace_id: row.workspace_id.unwrap_or(workspace),
            status: row.status.as_str().to_owned(),
            progress,
            download_url: finished.as_ref().map(|r| r.download_url.clone()),
            expires_at: finished.as_ref().map(|r| r.expires_at),
            byte_size: finished.as_ref().map(|r| r.byte_size),
            sha256: finished.as_ref().map(|r| r.sha256.clone()),
            created_at: row.created_at,
            finished_at: row.finished_at,
        }
    }
}

/// A page of exports.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ExportListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, newest first.
    pub data: Vec<ExportView>,
}

/// `POST /exports`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateExportRequest {
    /// `workspace` — the full-fidelity export.
    pub scope: Option<String>,
    /// `jsonl` inside a `zip`.
    pub format: Option<String>,
    /// Which groups to include. Empty means all of them.
    #[serde(default)]
    pub include: Vec<String>,
    /// An `age` public key to encrypt the archive under.
    ///
    /// **Refused with `422`** in this build: no `age` implementation is linked,
    /// and writing the archive in the clear against a request to encrypt it
    /// would be worse than saying no.
    pub encrypt_with_age_key: Option<String>,
}

impl tp_domain::error::Validate for CreateExportRequest {
    /// Every rule this body has — the one supported scope, the one supported
    /// format, the refusal to pretend at encryption, the group names — needs
    /// `include_groups()` and reads better beside the code that acts on it, so
    /// they stay in the handler. The impl exists because [`Idempotent`]
    /// deserializes through `ValidJson`.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        tp_domain::error::ValidationErrors::default().into_result()
    }
}

/// Start an export.
///
/// `Idem: req` (design-api.md §1.8). A workspace export is the single most
/// expensive walk in the product — every lead, every message, every event — and
/// a client that retries a timed-out `POST` must get its first job back rather
/// than start a second walk over the same tables.
///
/// The structural half is already here and predates the header: the job is
/// `deduped_on` `export:{workspace}` and `locked_on` the workspace, so a second
/// enqueue while one is queued is absorbed. The key adds what dedupe cannot —
/// the *same response*, so the retry learns the job id it already has.
#[utoipa::path(
    post,
    path = "/exports",
    tag = "exports",
    request_body = CreateExportRequest,
    responses(
        (status = 202, description = "The export job", body = ExportView),
        (status = 403, description = "The caller may not export lead data"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "An unsupported scope, format or encryption request, or no Idempotency-Key"),
    ),
)]
async fn create_export(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<CreateExportRequest>,
) -> Result<Response, ApiError> {
    // `leads:export`, not `leads:read`. It is a separate scope precisely so an
    // integration can read leads without being able to exfiltrate all of them
    // in one archive (design-api.md §2.5).
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)?;

    let payload = ExportPayload {
        scope: body.scope.unwrap_or_else(|| "workspace".to_owned()),
        format: body.format.unwrap_or_else(|| "jsonl".to_owned()),
        include: body.include,
        encrypt_with_age_key: body.encrypt_with_age_key,
    };

    if payload.scope != "workspace" {
        return Err(ApiError::field(
            "/scope",
            "unsupported_scope",
            "the only export scope is `workspace`",
        ));
    }
    if payload.format != "jsonl" {
        return Err(ApiError::field(
            "/format",
            "unsupported_format",
            "the archive is jsonl inside a zip; no other format is written",
        ));
    }
    if payload.encrypt_with_age_key.is_some() {
        return Err(ApiError::field(
            "/encrypt_with_age_key",
            "not_implemented",
            "this build links no age implementation, so the archive would be written in the \
             clear — which is not what was asked for",
        ));
    }
    let groups = include_groups();
    if let Some(unknown) = payload
        .include
        .iter()
        .find(|group| !groups.contains(&group.as_str()))
    {
        return Err(ApiError::field(
            "/include",
            "unknown_group",
            format!("`{unknown}` is not an export group; the groups are {groups:?}"),
        ));
    }

    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    let mut job = Enqueue::new(JOB_KIND, now)
        .for_workspace(workspace)
        // One export at a time per workspace, and a second request while one is
        // queued is absorbed rather than doubling the walk over the same tables.
        .locked_on(format!("workspace:{workspace}"))
        .deduped_on(format!("{JOB_KIND}:{workspace}"))
        .with_payload(serde_json::to_value(&payload).unwrap_or(serde_json::Value::Null));
    if let Some(user) = acting_person(scoped.principal()) {
        job = job.by_user(user);
    }

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let enqueued = tp_db::scoped_transaction(ctx.pool(), &scope, move |conn| {
            let job = job.clone();
            Box::pin(async move { tp_db::queue::enqueue::enqueue(&mut *conn, &job).await })
        })
        .await?;

        let row = inspect::get_job(ctx.pool(), &scope, enqueued.id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
        let payload = serde_json::to_value(ExportView::new(&row, workspace))
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::ACCEPTED, payload))
    })
    .await
}

/// Query parameters for `GET /exports`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ExportQuery {
    /// Page size.
    pub limit: Option<i64>,
}

/// This workspace's exports.
#[utoipa::path(
    get,
    path = "/exports",
    tag = "exports",
    params(ExportQuery),
    responses((status = 200, description = "The exports", body = ExportListResponse)),
)]
async fn list_exports(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ExportQuery>,
) -> Result<Json<ExportListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)?;
    let filter = JobFilter {
        kinds: vec![JOB_KIND.to_owned()],
        statuses: Vec::new(),
        created_after: None,
        created_before: None,
        lock_key_prefix: None,
    };
    let rows = inspect::list_jobs(
        state.ctx.pool(),
        &scoped.tenant.scope,
        &filter,
        None,
        query.limit.unwrap_or(50).clamp(1, 200),
    )
    .await?;
    Ok(Json(ExportListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| ExportView::new(row, scoped.tenant.workspace_id))
            .collect(),
    }))
}

/// One export.
#[utoipa::path(
    get,
    path = "/exports/{id}",
    tag = "exports",
    params(("id" = String, Path, description = "The export id")),
    responses(
        (status = 200, description = "The export", body = ExportView),
        (status = 404, description = "No such export in this workspace"),
    ),
)]
async fn get_export(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<JobId>,
) -> Result<Json<ExportView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)?;
    let row = inspect::get_job(state.ctx.pool(), &scoped.tenant.scope, id)
        .await?
        .filter(|row| row.kind == JOB_KIND)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(ExportView::new(&row, scoped.tenant.workspace_id)))
}

/// The token on a download URL.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DownloadQuery {
    /// The signed token minted when the export finished.
    pub token: Option<String>,
}

/// Fetch the archive.
///
/// Takes **no credential**: the signed token is the authorisation, and it is
/// checked before any database access. Every failure mode returns the same
/// `410`, because telling a caller with no valid token whether an export exists
/// is an enumeration oracle.
#[utoipa::path(
    get,
    path = "/exports/{id}/download",
    tag = "exports",
    params(("id" = String, Path, description = "The export id"), DownloadQuery),
    responses(
        (status = 200, description = "The archive", content_type = "application/zip"),
        (status = 410, description = "The token is missing, forged, expired, or names no export"),
    ),
)]
async fn download_export(
    State(state): State<AppState>,
    Path(id): Path<JobId>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    // One refusal for every reason, assembled once, so no future edit can make
    // one branch more informative than another.
    let gone = || ApiError::new(ErrorCode::ExportExpired);

    let token = query.token.ok_or_else(gone)?;
    // Before the database. A scanner hammering this path costs one HKDF and one
    // HMAC per request and never a connection.
    let claim = export::verify_download(
        state.ctx.keyring().map(std::convert::AsRef::as_ref),
        &token,
        state.ctx.now(),
    )
    .map_err(|_| gone())?;

    // The token names an export; so does the path. They must agree, or a valid
    // token for one archive would fetch another.
    if claim.job_id != id {
        return Err(gone());
    }

    // The workspace comes out of the token this instance signed, so the read
    // below can open `system_for(workspace)` — `file`'s policy admits a row by
    // `workspace_id = tp_current_workspace()`, and a bare system scope leaves
    // that empty. `claim.workspace` is `None` only for a v1 token still inside
    // its seven-day window; `stored_archive` documents what that arm does.
    let archive = export::stored_archive(&state.ctx, claim.workspace, id)
        .await
        .map_err(|_| gone())?
        .ok_or_else(gone)?;
    if archive.expires_at <= state.ctx.now() {
        return Err(gone());
    }

    let file = tokio::fs::File::open(&archive.storage_key)
        .await
        .map_err(|_| gone())?;
    let stream = chunks(file);

    // `attachment` with an explicit filename, and `nosniff`, so no browser can
    // be talked into rendering an archive as something else.
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", sanitize(&archive.filename)),
            ),
            (header::CONTENT_LENGTH, archive.byte_size.to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

/// How much of the archive is held in memory at once.
///
/// A workspace export is measured in gigabytes. Reading it into a `Vec` to
/// return it would put the whole thing in the process's heap and make one
/// download an OOM; 64 KiB is a comfortable read size and a fixed ceiling
/// regardless of archive size.
const CHUNK: usize = 64 * 1024;

/// Stream a file in bounded chunks.
///
/// Hand-rolled rather than `tokio_util::io::ReaderStream` because that lives
/// behind the `io` feature, and turning a feature on in the shared workspace
/// manifest to save fifteen lines is not a trade worth making while four
/// packages are landing at once.
fn chunks(
    file: tokio::fs::File,
) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(Some(file), |state| async move {
        let mut file = state?;
        let mut buffer = vec![0_u8; CHUNK];
        match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
            // End of file: yield nothing more.
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok(bytes::Bytes::from(buffer)), Some(file)))
            }
            // A read error mid-body cannot become a status code — the headers
            // are already sent — so it ends the stream after surfacing the
            // error, and the client sees a truncated body against a declared
            // `Content-Length`, which is exactly how it should look.
            Err(error) => Some((Err(error), None)),
        }
    })
}

/// Keep a filename to characters that cannot break out of the header.
///
/// The name is server-minted today, which is exactly why this is here: it costs
/// nothing now and it is the difference between a safe header and a header
/// injection the day somebody lets a caller name their own export.
fn sanitize(filename: &str) -> String {
    let cleaned: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(120)
        .collect();
    if cleaned.is_empty() {
        "export.zip".to_owned()
    } else {
        cleaned
    }
}

/// The person who asked for this export, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and `job.enqueued_by` is documented in the schema itself as
/// "user.id when operator-triggered, else NULL"
/// (`migrations/0060_queue_job.sql:32`); [`Enqueue::by_user`] calls it "the
/// human who asked for this". This job is a **whole-workspace export** — every
/// lead, message and reply the workspace holds, zipped and downloadable — so
/// its provenance is the one field that answers "who took a copy of everything".
/// Naming the key's minter there records a person as having taken an export
/// they may have no idea was taken, and it is not correctable afterwards.
///
/// `None` is the honest answer, and it is the value the column was designed to
/// carry for a non-operator enqueue: the same job kind is enqueued by the
/// scheduler with no user at all. What actually took the export stays
/// attributable through the audit log, which records the credential and its
/// owner, and this route is still gated on `lead_export`.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_key_takes_an_export_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `job.enqueued_by` claims for the export of
        // every lead the workspace has.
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
            "an API key is not a person, so `enqueued_by` stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually asked"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn a_filename_cannot_carry_a_header_break_or_a_traversal() {
        assert_eq!(sanitize("outhey-export-abc.zip"), "outhey-export-abc.zip");
        assert_eq!(sanitize("a\r\nSet-Cookie: x=1"), "aSet-Cookiex1");
        assert_eq!(sanitize("../../etc/passwd"), "....etcpasswd");
        assert_eq!(sanitize(""), "export.zip");
        assert_eq!(sanitize("\"\";"), "export.zip");
    }

    #[test]
    fn a_filename_is_bounded() {
        assert_eq!(sanitize(&"a".repeat(500)).len(), 120);
    }
}
