//! `GET /api/v1/gdpr/rights` — the manifest, held to what the code actually does.
//!
//! This file exists because a manifest generated from the code reads as more
//! authoritative than prose, and for one release it was less so. The Art. 15
//! entry said the workspace export "is machine-readable and it is complete"
//! while the same row's `status` said `Partial` and its `operator_must` said
//! there is no per-subject bundle — one field contradicting the two beside it,
//! served from an endpoint whose whole selling point is being generated rather
//! than written. `docs/self-host/privacy.md` §3.3 had it right; the generated
//! artefact had it wrong, and nothing compared them.
//!
//! Five things are checked, and the last two are the point:
//!
//! 1. **The manifest is mounted**, and so is every route it names. The module
//!    docs on `crates/tp-api/src/v1/gdpr.rs` have claimed since the manifest
//!    landed that "every one of these is called through the real router by
//!    `tests/privacy_rights_manifest.rs`". Until this file existed that
//!    sentence described nothing — the file was named in two doc comments and
//!    was never written — so an entry naming an unmounted route would have
//!    reassured somebody rather than failing a suite.
//! 2. **No entry may claim completeness unless it is a finished mechanism.**
//!    The class, not the instance: the defect was a sentence, and a sentence is
//!    what nothing was checking.
//! 3. **The claims about the archive are bound to the archive.** The Art. 15
//!    row names `WORKSPACE_TABLES`, `FORBIDDEN_COLUMNS`, `message_raw` and four
//!    warmup tables; those names are compared against
//!    `tp_app::jobs::export::WORKSPACE_TABLES` in both directions, so putting
//!    raw MIME on the walk fails here until the sentence is rewritten, and so
//!    does taking a warmup table off the excluded four.
//! 4. **The constant is what the endpoint serves.** Checks 2 and 3 read a
//!    `pub const`; this one signs in against a real database and reads the JSON
//!    a caller gets.
//! 5. **The Art. 16 row is held to what `PATCH /leads/{id}` does.** Checking
//!    the other rows turned up a second overclaim of the same kind — "Every
//!    personal field on a lead is editable, and the edit is audited" — where
//!    the address is the one field the route refuses to change and the edit
//!    writes no `audit_log_entry`. That row is now corrected and pinned by a
//!    real `PATCH`.
//!
//! The last two are gated on `OUTHEY_TEST_DATABASE_URL` and skip loudly when
//! it is unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed because a skip nobody can see is a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::body::Body;
use http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt as _;
use tp_api::v1::gdpr::{RIGHTS, RightEntry, RightStatus};
use tp_app::jobs::export::{FORBIDDEN_COLUMNS, WORKSPACE_TABLES};

// ── the routes exist ────────────────────────────────────────────────────────

fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ready_ctx(), None)
}

async fn openapi() -> serde_json::Value {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 32 * 1024 * 1024)
        .await
        .expect("the body reads");
    serde_json::from_slice(&bytes).expect("openapi.json is json")
}

#[tokio::test]
async fn the_manifest_route_is_mounted_and_authenticates_first() {
    // 404 would mean the handler exists and nothing reaches it — the failure
    // this repo has suffered repeatedly. 401 proves the route resolves and that
    // it refuses an anonymous caller before touching the database (the test
    // pool points at a port nothing listens on, so a query would hang or 500).
    let status = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/gdpr/rights")
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible")
        .status();
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "GET /api/v1/gdpr/rights answered {status}; the manifest is either unmounted or reachable \
         without a credential"
    );
}

/// Every `METHOD /path` any entry names, resolved against the real router's own
/// OpenAPI document.
///
/// The manifest's job is to point a caller at the mechanism. An entry naming a
/// route nobody mounted sends them somewhere that 404s while telling them the
/// right is served, which is worse than admitting it is not.
#[tokio::test]
async fn every_endpoint_the_manifest_names_is_mounted() {
    let document = openapi().await;

    // Positive control. A typo in the path lookup below would make every
    // assertion vacuously true, and this is the "zero is a hypothesis" trap:
    // prove the lookup finds something known to exist before trusting it to
    // find something that might not.
    assert!(
        document["paths"]["/gdpr/rights"]["get"].is_object(),
        "the lookup itself is broken: the manifest's own route is not in openapi.json"
    );

    let mut checked = 0_usize;
    for entry in RIGHTS {
        for endpoint in entry.endpoints {
            let (method, path) = endpoint
                .split_once(' ')
                .unwrap_or_else(|| panic!("`{endpoint}` is not `METHOD /path`"));
            let method = method.to_ascii_lowercase();
            assert!(
                document["paths"][path][&method].is_object(),
                "`{}` names `{endpoint}`, which is not in openapi.json — the manifest points a \
                 data subject's controller at a route that does not exist",
                entry.citation
            );
            checked = checked.saturating_add(1);
        }
    }
    assert!(
        checked >= 10,
        "only {checked} endpoints were checked; the manifest has lost its endpoint lists"
    );
}

// ── no entry may claim to be finished when it says it is not ────────────────

/// Words that assert there is nothing missing.
///
/// Matched case-insensitively as substrings. Every one of them appeared in, or
/// is a near neighbour of, the sentence this file was written about: "A
/// **full-fidelity** workspace export … it is **complete**."
///
/// The list is deliberately about *completeness* and not about quality. "The
/// same export that serves Art. 15" and "the categories collected are visible
/// in the archive's own structure" are specific, are not claims that a right is
/// finished, and must keep passing — a check that forces the manifest to be
/// vague is not an improvement on one that let it lie.
///
/// A `Mechanism` row is exempt, which is why the Art. 17 entry may say its
/// certificate names "every table it touched": that one is a finished mechanism
/// and the sentence is checked by `tests/privacy_erasure.rs` against the
/// columns the job clears.
const COMPLETENESS_CLAIMS: &[&str] = &[
    "complete",
    "full-fidelity",
    "full fidelity",
    "everything",
    "every row",
    "every table",
    "in its entirety",
    "exhaustive",
    "nothing is missing",
    "nothing is left out",
];

fn overclaim(text: &str) -> Option<&'static str> {
    let haystack = text.to_lowercase();
    COMPLETENESS_CLAIMS
        .iter()
        .copied()
        .find(|claim| haystack.contains(claim))
}

/// The class this file closes.
///
/// A `Partial` row that describes itself as complete is self-contradicting on
/// its face, and the contradiction is invisible to every check that existed:
/// the status was right, the `operator_must` was right, the endpoints were
/// mounted, and the one free-text field nobody compared to anything was wrong.
#[test]
fn no_right_may_claim_completeness_unless_it_is_a_finished_mechanism() {
    for entry in RIGHTS {
        if entry.status == RightStatus::Mechanism {
            continue;
        }
        if let Some(claim) = overclaim(entry.what_exists) {
            panic!(
                "`{}` is {:?} and its `what_exists` says `{claim}`: a right this build does not \
                 finish must not describe itself as finished. Say what the mechanism does and \
                 name what is missing. Text was: {}",
                entry.citation, entry.status, entry.what_exists
            );
        }
    }
}

/// The same rule from the other side, so the check cannot be defeated by
/// downgrading the vocabulary instead of the claim.
#[test]
fn the_overclaim_detector_detects_the_overclaim_that_was_shipped() {
    // The exact sentence that was served from `GET /api/v1/gdpr/rights`. If a
    // future edit narrows `COMPLETENESS_CLAIMS` until this passes, the guard
    // above stops guarding anything, and this fails instead.
    let shipped = "A full-fidelity workspace export as JSONL in a zip, with a signed download. \
                   It is machine-readable and it is complete.";
    assert!(
        overclaim(shipped).is_some(),
        "the detector no longer recognises the claim it was written for"
    );
    // And it does not fire on an honest sentence, so the guard is not simply a
    // ban on describing anything.
    assert!(
        overclaim("Every personal field on a lead is editable, and the edit is audited.").is_none(),
        "the detector fires on an honest sentence, which makes the manifest vaguer, not truer"
    );
}

// ── the archive claims are bound to the archive ─────────────────────────────

/// The four warmup tables `export.rs` documents as deliberately excluded.
///
/// Two carry the warmup filter tag and `warm_header_hmac` — a shared secret —
/// one (`warmup_pairing`) names another tenant's mailbox, domain and workspace,
/// and one is a debug trail pointing at rows that are not in the archive.
const EXCLUDED_WARMUP_TABLES: &[&str] = &[
    "warmup_filter_tag",
    "warmup_message",
    "warmup_pairing",
    "warmup_rescue_action",
];

fn walked_tables() -> Vec<&'static str> {
    WORKSPACE_TABLES.iter().map(|table| table.table).collect()
}

/// The entry that describes what the archive holds.
///
/// Found by the constant it cites rather than by index, so reordering `RIGHTS`
/// does not silently point this test at a different row.
fn archive_entry() -> &'static RightEntry {
    let mut found = RIGHTS
        .iter()
        .filter(|entry| entry.what_exists.contains("WORKSPACE_TABLES"));
    let entry = found
        .next()
        .expect("one right describes the archive by naming `WORKSPACE_TABLES`");
    assert!(
        found.next().is_none(),
        "two entries describe the archive; they will drift, and this test would only hold one"
    );
    entry
}

#[test]
fn the_archive_description_names_the_routes_that_produce_it() {
    let entry = archive_entry();
    assert_eq!(entry.citation, "GDPR Art. 15");
    assert!(
        entry
            .endpoints
            .iter()
            .any(|route| route.contains("/exports")),
        "the row describing the archive must name the route that makes one"
    );
}

/// Raw MIME: the sentence and the walk, in both directions.
///
/// `message_raw` is a separate month-partitioned table that has never been on
/// the walk, and both `export.rs`'s module comment and design-api.md §4.25 said
/// otherwise for a long time. Adding it is a real decision about archive size
/// and about exporting data past its own retention window — so if somebody
/// makes it, this fails until the manifest stops calling it excluded.
#[test]
fn the_raw_mime_exclusion_is_true_of_the_walk() {
    let walked = walked_tables();
    let sentence_excludes_it = archive_entry().what_exists.contains("message_raw");
    assert_eq!(
        sentence_excludes_it,
        !walked.contains(&"message_raw"),
        "the Art. 15 entry and `WORKSPACE_TABLES` disagree about raw MIME: the sentence {} it as \
         left out while the walk {} it",
        if sentence_excludes_it {
            "names"
        } else {
            "does not name"
        },
        if walked.contains(&"message_raw") {
            "reads"
        } else {
            "does not read"
        },
    );
}

/// "Four warmup tables" is a count, and a count can go stale.
#[test]
fn the_four_excluded_warmup_tables_are_still_four_and_still_excluded() {
    let walked = walked_tables();
    let still_excluded = EXCLUDED_WARMUP_TABLES
        .iter()
        .filter(|table| !walked.contains(*table))
        .count();
    assert_eq!(
        still_excluded, 4,
        "the Art. 15 entry says four warmup tables are left out, and {still_excluded} of \
         {EXCLUDED_WARMUP_TABLES:?} are: a warmup table joined the walk and the sentence was not \
         rewritten"
    );
    assert!(
        archive_entry().what_exists.contains("four warmup tables"),
        "the count is checked against the walk here; the sentence has to state it for that to \
         mean anything"
    );
    // The positive control for the filter above: a table that *is* walked must
    // not be counted as excluded, or the assertion would pass on any input.
    assert!(
        walked.contains(&"warmup_daily_stat"),
        "the per-day warmup series is exported, and this test's notion of `walked` must see it"
    );
}

/// Credentials: the sentence names the mechanism, and the mechanism exists.
#[test]
fn the_credential_stripping_claim_names_a_list_that_is_not_empty() {
    assert!(
        !FORBIDDEN_COLUMNS.is_empty(),
        "the manifest tells a controller credentials are stripped; the list that strips them is \
         empty"
    );
    let what_exists = archive_entry().what_exists;
    assert!(
        what_exists.contains("FORBIDDEN_COLUMNS"),
        "the archive description must name the list, so a reader can check it rather than trust it"
    );
    assert!(
        what_exists.contains("[excluded]"),
        "a forbidden column is written as the string `[excluded]` rather than dropped, which is \
         how an archive distinguishes `we do not export this` from `no such column`; the \
         manifest should say the word the reader will actually find"
    );
}

/// The archive is per workspace, and the manifest must not let that be missed.
#[test]
fn the_archive_description_says_it_is_not_subject_scoped() {
    let entry = archive_entry();
    assert_ne!(
        entry.status,
        RightStatus::Mechanism,
        "the walk is `where workspace_id = $1`; a workspace-scoped archive cannot be a finished \
         answer to a data subject's request"
    );
    assert!(
        entry.what_exists.contains("workspace-scoped"),
        "the whole of the `Partial` grade is that this is a workspace export and not a subject \
         export; the `what_exists` has to say so rather than leaving it to `operator_must`"
    );
    assert!(
        entry.what_exists.contains("manifest.json"),
        "`manifest.json` is what settles the question for a given build, and the entry pointing \
         at it is what stops this sentence from being believed over the archive itself"
    );
}

// ── and the constant is what a caller is actually served ────────────────────

/// A registered owner of a fresh workspace, and the headers its calls need.
struct Owner {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl Owner {
    async fn register(url: String, prefix: &str) -> Self {
        let ctx = common::ctx_with_database(url);
        let registered = common::register_owner(&ctx, prefix).await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    async fn call(&self, method: &str, path: &str, body: Option<&str>) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            )
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
            .expect("a valid request");
        let response = tp_api::router(self.ctx.clone(), None)
            .oneshot(request)
            .await
            .expect("the router is infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("the body reads");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// How many `audit_log_entry` rows this workspace has.
    async fn audit_rows(&self) -> i64 {
        sqlx::query_scalar::<_, i64>("select count(*) from audit_log_entry where workspace_id = $1")
            .bind(self.workspace_id.as_uuid())
            .fetch_one(self.ctx.pool())
            .await
            .expect("the audit log reads")
    }

    /// How many `event` rows of one type this workspace has.
    async fn event_rows(&self, event_type: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "select count(*) from event where workspace_id = $1 and type = $2",
        )
        .bind(self.workspace_id.as_uuid())
        .bind(event_type)
        .fetch_one(self.ctx.pool())
        .await
        .expect("the event log reads")
    }
}

/// The whole point of checks 2 and 3 is that they guard the *served* text.
///
/// They read a `pub const`. This reads the JSON body of a real `GET`, signed in
/// as a real owner of a real workspace, through the real router — so a future
/// change that leaves `RIGHTS` honest and serves something else fails here.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_manifest_a_caller_receives_is_the_honest_one() {
    let url = common::require_database_url();
    let owner = Owner::register(url, "rights").await;
    let (status, body) = owner.call("GET", "/api/v1/gdpr/rights", None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an owner could not read the rights manifest: {body}"
    );

    let rows = body["data"]
        .as_array()
        .expect("the manifest carries its rows");
    assert_eq!(
        rows.len(),
        RIGHTS.len(),
        "the endpoint served {} rows and the constant has {}",
        rows.len(),
        RIGHTS.len()
    );

    let mut seen_partial = 0_usize;
    for row in rows {
        let citation = row["citation"].as_str().expect("every row cites a statute");
        let status = row["status"].as_str().expect("every row states a status");
        let what_exists = row["what_exists"]
            .as_str()
            .expect("every row says what exists");
        if status == "mechanism" {
            continue;
        }
        seen_partial = seen_partial.saturating_add(1);
        if let Some(claim) = overclaim(what_exists) {
            panic!(
                "the served manifest says `{claim}` under `{citation}`, whose status is \
                 `{status}`: {what_exists}"
            );
        }
    }
    assert!(
        seen_partial >= 5,
        "only {seen_partial} rows were unfinished; if every right became a finished mechanism the \
         check above stopped checking anything"
    );

    // And the Art. 15 row specifically, since that is the one that was wrong.
    let access = rows
        .iter()
        .find(|row| row["citation"] == "GDPR Art. 15")
        .expect("the manifest still lists the right of access");
    let what_exists = access["what_exists"].as_str().unwrap_or_default();
    assert_eq!(access["status"], "partial");
    assert!(
        what_exists.contains("manifest.json") && what_exists.contains("workspace-scoped"),
        "the Art. 15 row a caller receives no longer points at the archive's own manifest or \
         admits its scope: {what_exists}"
    );
}

/// The Art. 16 row, held to what `PATCH /leads/{id}` does when you call it.
///
/// Art. 15 was the row privacy.md flagged. This is the one nobody had checked,
/// and it was wrong the same way: it said "Every personal field on a lead is
/// editable, and the edit is audited" when the address is not editable — the
/// handler clears `request.email` and `tp_db::repo::lead::UPDATABLE_COLUMNS`
/// does not list `email` either — and the update path writes a `lead_updated`
/// event rather than an `audit_log_entry`; nothing outside
/// `services/identity.rs`, `services/workspace.rs` and `services/bootstrap.rs`
/// calls `audit::append` at all.
///
/// Under Art. 16 a wrong address is the archetypal thing a subject asks to have
/// corrected, so "every personal field is editable" was the least affordable
/// place in the manifest to be approximately right.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_rectification_row_matches_what_patching_a_lead_actually_does() {
    let url = common::require_database_url();
    let owner = Owner::register(url, "rectify").await;

    let (status, lead) = owner
        .call(
            "POST",
            "/api/v1/leads",
            Some(r#"{"email":"wrong@acme.example","first_name":"Wrong"}"#),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "the fixture lead: {lead}");
    let id = lead["id"].as_str().expect("a lead id").to_owned();
    assert_eq!(lead["email"], "wrong@acme.example");

    let audit_before = owner.audit_rows().await;

    // A subject asking for both corrections at once: the name and the address.
    let (status, patched) = owner
        .call(
            "PATCH",
            &format!("/api/v1/leads/{id}"),
            Some(r#"{"email":"right@acme.example","first_name":"Right"}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the correction: {patched}");

    assert_eq!(
        patched["first_name"], "Right",
        "an ordinary personal field did not change, so this test proves nothing about the one \
         that did not"
    );
    assert_eq!(
        patched["email"], "wrong@acme.example",
        "`PATCH /leads/{{id}}` corrected the address. If that is now supported the Art. 16 entry \
         has to stop saying it is not. Two independent things stop it today — the handler's \
         `request.email = None` and `UPDATABLE_COLUMNS` in `tp_db::repo::lead`, which has no \
         `email` in it — and this asserts the behaviour rather than either one, because removing \
         only the first changes nothing"
    );

    assert!(
        owner.event_rows("lead_updated").await >= 1,
        "the manifest says the change is emitted as a `lead_updated` event; no such row exists"
    );
    assert_eq!(
        owner.audit_rows().await,
        audit_before,
        "an edit wrote an `audit_log_entry`. That is a better world than the one the manifest \
         describes — say so in `what_exists` and delete this assertion"
    );

    let entry = RIGHTS
        .iter()
        .find(|entry| entry.citation == "GDPR Art. 16")
        .expect("the manifest still lists rectification");
    assert!(
        entry.what_exists.contains("drops `email`"),
        "the row must name the field the route refuses to change, because that field is the one \
         an Art. 16 request is usually about"
    );
    assert!(
        entry.what_exists.contains("no `audit_log_entry`"),
        "the row used to say the edit is audited; whatever it says now has to distinguish the \
         event log from the audit log, because the Art. 17 row means the audit log when it says \
         audit"
    );
}
