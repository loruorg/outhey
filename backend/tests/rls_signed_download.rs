//! Signed downloads, fetched for real as a non-superuser member of
//! `outhey_app`.
//!
//! # What was broken
//!
//! `GET /files/{id}/download?token=…` and `GET /exports/{id}/download?token=…`
//! carry no credential — the MAC is the authorisation — so the handler had no
//! tenant to scope its connection to and read the row under a bare
//! [`tp_db::WorkspaceScope::system`]. `file`'s policy (`file_tenant_or_avatar`,
//! migration 0020) admits a row by `workspace_id = tp_current_workspace()`, or
//! by `workspace_id is null and uploaded_by_user_id = tp_current_user()`. A bare
//! system scope leaves **both** of those GUCs empty, so it matches nothing: the
//! read was invisible to the application role, and every signed download —
//! including every data export — answered `410 Gone`.
//!
//! It has only ever worked because the shipped deployment connects as a
//! superuser with `rolbypassrls` (#69), which skips policies altogether. The
//! comment at the call site claimed the *system scope* was what made the row
//! visible. It never was.
//!
//! # What the fix is, and what this file proves
//!
//! The workspace now travels **inside the signed token** (`2.` bodies), so the
//! handler can open `system_for(workspace)` before the lookup. The workspace is
//! a value this instance signed, not one the caller supplied — the same shape
//! `tp_db::crypto::token`'s share links already use.
//!
//! [`a_signed_file_link_serves_its_bytes_as_the_application_role`] is the
//! end-to-end claim: register, store a blob, mint a link through
//! `GET /files/{id}/link`, then fetch that URL **with no cookie, no
//! `X-Workspace-Id` and no API key**, on a pool authenticated as
//! `outhey_rls_probe`, and compare the bytes.
//!
//! Both tests carry their own before/after measurement, because a green
//! end-to-end test does not by itself say *why* it is green — it would pass
//! just as well on a superuser connection. Each one calls the shipping
//! functions on both paths and asserts the pair:
//!
//! | read | scope | rows |
//! |------|-------|------|
//! | `repo::file::find_signed` (the old, unscoped read) | `system()` | 0 |
//! | `repo::file::find` (what the v2 arm calls) | `system_for(ws)` | 1 |
//!
//! The shipping functions and not a paraphrase of their SQL: a paraphrase that
//! drifted would pass while the endpoint failed, which is precisely how the
//! original defect survived.
//!
//! # v1 tokens are not covered here, and cannot be
//!
//! Both verifiers still accept the old `1.` body — an export link is mailed and
//! lives seven days, so refusing them would break every outstanding URL at the
//! moment of the upgrade. Nothing mints one any more, and the key derivation is
//! private to each module, so a v1 token cannot be constructed from an
//! integration test. The v1 round trip is covered by the unit tests next to the
//! code (`v1::files::tests::a_v1_link_still_verifies_and_names_no_workspace`
//! and its export twin). What is **not** covered anywhere, and is stated rather
//! than implied: a v1 token still reads through the old unscoped path, so on a
//! hardened deployment it still answers 410. That is unchanged behaviour, not a
//! new one, and the arm is deletable once no v1 token can be inside its window.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

// The login role every read in this file authenticates as, its password and the
// one statement that creates it — all from `common`, which is also where
// `tests/rls_system_scope.rs` and `tests/rls_sweep_descent.rs` now take them.
// Four test binaries racing to create one cluster-wide role is expected and is
// handled there; `common::restricted_probe_dsn` carries the measurement.
use common::{CREATE_PROBE_ROLE_SQL, RESTRICTED_PASSWORD, RESTRICTED_ROLE};

use axum::body::{Body, Bytes};
use chrono::Duration;
use http::{Request, StatusCode};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tp_app::AppCtx;
use tp_db::WorkspaceScope;
use tp_db::repo::file::{self, NewFile};
use tp_domain::ids::{FileId, JobId, UserId, WorkspaceId};

/// The bytes the download has to return. Not empty, and not a round number:
/// a zero-length body would compare equal to a great many failures.
const BLOB: &[u8] = b"outhey task #75: the workspace is inside the MAC\n";

#[test]
fn the_probe_role_literals_match_the_constants() {
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_ROLE));
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_PASSWORD));
    assert!(
        CREATE_PROBE_ROLE_SQL.contains("in role outhey_app"),
        "the probe must inherit the application role's grants, or every read below would \
         fail on `permission denied` and look like a row-level-security result"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The file download
// ─────────────────────────────────────────────────────────────────────────────

/// Mint a link through the API and fetch it with no credential at all.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_signed_file_link_serves_its_bytes_as_the_application_role() {
    let fixture = Fixture::build("rlsdl").await;
    let (id, path) = fixture.store("attachment", "note.txt", "text/plain").await;

    // ── the measurement, before the endpoint is involved ────────────────────
    //
    // The two shipping reads, on the two scopes, as `outhey_app`. This is the
    // defect and the repair in four lines, and it is what stops the end-to-end
    // assertion below from being satisfied by a superuser connection.
    let scope = WorkspaceScope::system();
    let mut conn = scope
        .acquire(fixture.app.pool())
        .await
        .expect("a system-scoped connection");
    let unscoped = file::find_signed(&mut conn, id)
        .await
        .expect("the statement executes");
    drop(conn);
    assert!(
        unscoped.is_none(),
        "`file::find_signed` under a bare system scope found the row, so this database is \
         not enforcing row-level security on `file` and nothing below proves anything. \
         Check that the pool really connected as `{RESTRICTED_ROLE}`."
    );

    let scope = WorkspaceScope::system_for(fixture.workspace);
    let mut conn = scope
        .acquire(fixture.app.pool())
        .await
        .expect("a workspace-scoped connection");
    let scoped = file::find(&mut conn, fixture.workspace, id)
        .await
        .expect("the statement executes");
    drop(conn);
    assert!(
        scoped.is_some(),
        "`file::find` under `system_for(workspace)` did not find the row the workspace \
         owns. The repair rests on this being visible; if it is not, the token change \
         cannot help and the policy is the thing to look at."
    );

    // ── the endpoint ────────────────────────────────────────────────────────
    let (status, link) = fixture
        .call_json(fixture.authenticated(&format!("/api/v1/files/{}/link", id.as_uuid())))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "`GET /files/{{id}}/link` must mint a link for the owner: {link}"
    );
    let url = link["url"].as_str().expect("the link carries a url");
    let path_and_query = download_path(url);
    assert!(
        path_and_query.contains("token="),
        "the minted url must carry a token: {url}"
    );

    // No cookie, no `X-Workspace-Id`, no API key. The MAC is the whole of the
    // authorisation, which is the point of the route.
    let (status, bytes) = fixture
        .call_bytes(
            Request::builder()
                .method("GET")
                .uri(&path_and_query)
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the signed download answered {status} as `{RESTRICTED_ROLE}`. Before task #75 this \
         was a 410 for every file on any deployment that cannot bypass RLS: the handler \
         read the row under a bare system scope, where `file_tenant_or_avatar` matches \
         nothing. Body: {}",
        String::from_utf8_lossy(&bytes)
    );
    assert_eq!(
        bytes.as_ref(),
        BLOB,
        "the download returned the wrong bytes"
    );

    let _ = std::fs::remove_file(&path);
}

// ─────────────────────────────────────────────────────────────────────────────
// The export download
// ─────────────────────────────────────────────────────────────────────────────

/// The same claim for `GET /exports/{id}/download`, whose token is minted by
/// the export job rather than by a route.
///
/// Seeded as a `file` row of kind `export` rather than by running an export:
/// `stored_archive` reads exactly that row, and standing up a real export job
/// would test the walk, not the scope.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_signed_export_link_serves_its_archive_as_the_application_role() {
    let fixture = Fixture::build("rlsxp").await;
    let (id, path) = fixture
        .store("export", "outhey-export.zip", "application/zip")
        .await;
    let job = JobId::from_uuid(id.as_uuid());

    // ── the measurement, using the shipping function on both paths ──────────
    let v1 = tp_app::jobs::export::stored_archive(&fixture.app, None, job)
        .await
        .expect("the statement executes");
    assert!(
        v1.is_none(),
        "`stored_archive(None, …)` — the v1 path, a bare system scope — found the row as \
         `{RESTRICTED_ROLE}`, so this database is not enforcing RLS on `file` and the rest \
         of this test proves nothing"
    );
    let v2 = tp_app::jobs::export::stored_archive(&fixture.app, Some(fixture.workspace), job)
        .await
        .expect("the statement executes");
    assert!(
        v2.is_some(),
        "`stored_archive(Some(workspace), …)` did not find the archive its own workspace \
         owns; the repair depends on it"
    );

    // ── the endpoint ────────────────────────────────────────────────────────
    let keyring = common::keyring_for(fixture.app.config());
    let token = tp_app::jobs::export::sign_download(
        &keyring,
        fixture.workspace,
        job,
        fixture.app.now() + tp_app::jobs::export::DOWNLOAD_TTL,
    )
    .expect("the test keyring has an active version");

    let (status, bytes) = fixture
        .call_bytes(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/exports/{}/download?token={token}",
                    job.as_uuid()
                ))
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the signed export download answered {status} as `{RESTRICTED_ROLE}`. This is the \
         route the GDPR export mails a link to, so before task #75 leaving with your data \
         did not work on any deployment that cannot bypass RLS. Body: {}",
        String::from_utf8_lossy(&bytes)
    );
    assert_eq!(
        bytes.as_ref(),
        BLOB,
        "the download returned the wrong bytes"
    );

    let _ = std::fs::remove_file(&path);
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture
// ─────────────────────────────────────────────────────────────────────────────

/// A registered owner, plus a context whose pool authenticates as the probe.
struct Fixture {
    /// The context under test. Everything it touches runs as
    /// [`RESTRICTED_ROLE`].
    app: AppCtx,
    workspace: WorkspaceId,
    user: UserId,
    session: String,
}

impl Fixture {
    /// Register as the owner, then hand everything else to the probe role.
    ///
    /// Registration deliberately runs on the **owner** context, and the probe
    /// takes over from there. Signup is a different subject with its own
    /// coverage; running it here would put an unrelated failure — an audit
    /// chain-head timeout, a policy on `workspace` — inside a file whose claim
    /// is about downloads, and a red would not say which.
    async fn build(label: &str) -> Self {
        let owner_dsn = common::require_database_url();
        let owner_pool = PgPool::connect(&owner_dsn)
            .await
            .expect("the test database is reachable");

        let Some(app_dsn) = common::restricted_probe_dsn(&owner_pool, &owner_dsn).await else {
            // Not a skip. As the database owner every assertion here passes on
            // the broken code too, so falling back would be worse than failing.
            panic!(
                "could not create a non-superuser login role, so this file would only be \
                 able to run as the database owner — which passes whether or not the \
                 defect is fixed. Point OUTHEY_TEST_DATABASE_URL at a role that can \
                 CREATE ROLE, or pre-create `{RESTRICTED_ROLE}` as a member of \
                 `outhey_app` with password `{RESTRICTED_PASSWORD}`."
            );
        };

        let owner_ctx = common::ctx_with_database(owner_dsn);
        let owner = common::register_owner(&owner_ctx, label).await;

        // The frozen clock on both sides, deliberately. The session was minted
        // under the harness default (2026-01-05) and is checked against
        // whatever clock the context under test carries; a system clock here
        // would expire it before the first request and the failure would look
        // like an authorisation defect.
        let app = common::TestCtx::on(app_dsn).build();
        assert_role_cannot_bypass_rls(app.pool()).await;

        Self {
            app,
            workspace: owner.workspace_id,
            user: owner.user.id,
            session: owner.session.token.expose().to_owned(),
        }
    }

    /// Write [`BLOB`] to a real path and record it as a `file` row.
    ///
    /// The bytes have to exist on disk: `stream_row` opens `storage_key` and
    /// answers 410 when it cannot, which is the same 410 the defect produced.
    /// A test that skipped the write could not tell the two apart.
    async fn store(&self, kind: &str, filename: &str, content_type: &str) -> (FileId, String) {
        let id = FileId::new();
        let path = std::env::temp_dir().join(format!("outhey-{}-{}", kind, id.as_uuid()));
        std::fs::write(&path, BLOB).expect("the blob writes to the temporary directory");
        let storage_key = path.to_string_lossy().into_owned();

        let scope = WorkspaceScope::authorized(self.workspace, tp_db::Actor::User(self.user));
        let mut conn = scope
            .acquire(self.app.pool())
            .await
            .expect("a workspace-scoped connection");
        file::insert(
            &mut conn,
            self.workspace,
            id,
            &NewFile {
                kind: kind.to_owned(),
                filename: filename.to_owned(),
                content_type: content_type.to_owned(),
                byte_size: i64::try_from(BLOB.len()).expect("the blob is small"),
                sha256: <sha2::Sha256 as sha2::Digest>::digest(BLOB).to_vec(),
                storage_backend: "local".to_owned(),
                storage_key: storage_key.clone(),
                uploaded_by_user_id: Some(self.user),
                // Comfortably inside the link's own window, so nothing below is
                // measuring the retention sweeper by accident.
                expires_at: Some(self.app.now() + Duration::days(7)),
            },
            self.app.now(),
        )
        .await
        .expect("the file row inserts as the application role");
        drop(conn);
        (id, storage_key)
    }

    /// A request carrying the owner's session and workspace.
    fn authenticated(&self, path: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(path)
            .header("cookie", format!("tp_session={}", self.session))
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace.as_uuid().to_string(),
            )
            .body(Body::empty())
            .expect("a valid request")
    }

    async fn call_bytes(&self, request: Request<Body>) -> (StatusCode, Bytes) {
        let app = tp_api::router(self.app.clone(), None);
        let response = app
            .oneshot(request)
            .await
            .expect("the router is infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("the body reads");
        (status, bytes)
    }

    async fn call_json(&self, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let (status, bytes) = self.call_bytes(request).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

/// The path and query of a minted link, without the configured origin.
///
/// `oneshot` takes a path, not an absolute URL, and the origin comes from
/// `TP_PUBLIC_URL` rather than from anything this test controls.
fn download_path(url: &str) -> String {
    let cut = url.find("/api/v1/").unwrap_or(0);
    url[cut..].to_owned()
}

/// The whole file is worthless if the connection can skip policies.
async fn assert_role_cannot_bypass_rls(pool: &PgPool) {
    let row = sqlx::query(
        "select current_user::text as who, \
                (select rolsuper from pg_roles where rolname = current_user) as super, \
                (select rolbypassrls from pg_roles where rolname = current_user) as bypass",
    )
    .fetch_one(pool)
    .await
    .expect("the connection reports its own role");

    let who: String = row.get("who");
    assert_eq!(
        who, RESTRICTED_ROLE,
        "the context under test connected as `{who}`, not `{RESTRICTED_ROLE}`"
    );
    assert!(
        !row.get::<bool, _>("super") && !row.get::<bool, _>("bypass"),
        "`{who}` can bypass row-level security, so this file proves nothing"
    );
}
