//! THE SINK MAP — every client-visible error surface, and what feeds it.
//!
//! # Why this file exists
//!
//! The product has one invariant about database error text: **no `DbError`
//! variant's `Display` may carry server-written text**, because that text
//! reaches tenant-visible sinks. It is load-bearing and it held — but it held
//! because three separate people checked three separate places, and that method
//! failed here three times running. Each of the three prior leak audits was
//! rigorous about its own sink and silent about the others; the third found that
//! `job.last_error` — serialised verbatim to **every** workspace role holding
//! `Permission::JobRead` — had never been looked at by the first two.
//!
//! So this file does the thing none of them did: it enumerates the sinks
//! **first**, from the response types, and traces each one backwards to its
//! writer. That enumeration is [`ROSTER`] below — and it is a **test**, not a
//! table, because the first thing the table did was drift.
//!
//! # The map is a test now, because the table is what drifted
//!
//! The map is built from the wire inwards: `crates/tp-api/src/v1/` is walked
//! for every `pub` field named `error`, `last_error`, `failure_reason`,
//! `reason_detail` or `error_detail`, and each hit is traced backwards to its
//! writer.
//!
//! This file used to carry a
//! hand-maintained table of thirteen, introduced with the words "thirteen
//! surfaces, not the nine any previous pass counted" — better than nine, and
//! still an undercount **by the file's own stated method**, which is precisely
//! the failure the file exists to stop. Six `pub` fields were simply absent
//! (`providers.rs::TestProviderResponse.error`,
//! `imports.rs::ImportView.failure_reason`,
//! `mailboxes.rs::TimelineEntryView.reason_detail`,
//! `webhooks.rs::TestDeliveryResponse.error`,
//! `tracking_domains.rs::VerificationView.failure_reason`, and the second of
//! `mailbox_oauth.rs::ResultResponse`'s two fields). A seventh,
//! `mailbox_oauth.rs::CallbackQuery.error`, is an inbound query parameter and
//! correctly not a sink — but the table did not record it as *excluded* either,
//! so the next reader had to re-derive that judgement from nothing.
//!
//! All seven trace clean. That is not the point. The point is that they were
//! **cleared by reading**, which is the method this file was written to
//! replace, and that nothing would have said so.
//!
//! So the roster moved into [`ROSTER`] below, and
//! [`the_sink_roster_is_exactly_what_the_grep_that_built_it_finds`] re-runs the
//! walk and fails on any difference — a field added, removed, renamed, or moved
//! to a different type. It cannot decide *what feeds* a new field; no test can.
//! What it can do is make a new field impossible to add **silently**, which is
//! the only failure this map has ever actually had.
//!
//! ## Two sinks the walk cannot see
//!
//! Kept here in prose, deliberately, so that the difference between "in the
//! roster" and "known about" is visible:
//!
//! * **job history `data`** (`v1/jobs.rs`, the `GET /jobs/{id}/history`
//!   payload) — the same `job.last_error` column as `JobView.error`, reached
//!   through a `serde_json::Value` that carries no `pub` field of its own.
//! * **the RFC 9457 problem document's `detail`** — built in
//!   `tp-api/src/error.rs`, not declared as a struct field in `v1/`. Fed by a
//!   `DbError`, and suppressed on 5xx.
//!
//! ## The two that were newly found to be **yes**, and are why this file exists
//!
//! Both are wider than the sink everyone knew about:
//!
//! * `notifications.rs::DeliveryView.error` —
//!   `services/notification.rs::post_webhook` maps a `DbError` from
//!   `scope.acquire` and from `repo::channel_credential` into the `jsonb` that
//!   becomes `notification_delivery.error`. That column is read under
//!   `Permission::WorkspaceRead`, which `Viewer` holds — every workspace role,
//!   against `job.last_error`'s narrower `Permission::JobRead`.
//! * `mailbox_oauth.rs::ResultResponse.error_detail` —
//!   `services/mailbox_oauth.rs` writes `Failure::detail` to
//!   `mailbox_oauth_state.error_detail`, which
//!   `GET /mailboxes/oauth/result/{state}` serialises.
//!
//! Both were safe as `DbError` carriers, for the one reason the invariant
//! exists. Neither was safe for `commit()` — see below.
//!
//! # What the map missed, and what this file actually gates
//!
//! Those same two sinks also carried a **raw `sqlx::Error`**, which is a leak the
//! `DbError` invariant cannot prevent because the value never becomes a
//! `DbError`. `PgTransaction::commit` returns `Result<(), sqlx::Error>`, and
//! `sqlx::Error::Database`'s `Display` is `"error returned from database: {0}"`
//! over the `PgDatabaseError` — which renders `db.message()` verbatim: the table
//! it refused, the constraint it tripped, the object it could not see.
//!
//! Three sites stringified it directly, and two of them reached a tenant:
//!
//! ```text
//! jobs/analytics_rollup.rs   JobError::retryable("database", error.to_string())
//!                            -> job.last_error          -> JobView.error  LIVE
//! services/mailbox_oauth.rs  Failure::new("storage_failed", error.to_string())
//!                            -> mailbox_oauth_state     -> ResultResponse LIVE (x2)
//! services/mailbox_oauth.rs  OAuthConnectError::Storage(error.to_string())
//!                            -> 500, detail suppressed  -> log only  (x4)
//! ```
//!
//! The first is the sink the whole invariant was built to protect, still leaking
//! after three audits, because the leak arrived by a route none of them modelled.
//! And the giveaway is invisible at the call site: on the two lines above it in
//! that same function, `error` **is** a `DbError` and `.to_string()` is correct.
//!
//! That is the class this file gates. It is greppable, it has exactly one safe
//! spelling, and no type can catch it — `impl Into<String>` and
//! `impl Fn(E) -> _ where E: Display` both accept a `sqlx::Error` happily.
//!
//! # Why a source gate is the right mechanism here and not a smell
//!
//! Because the alternative is another inspection, and inspection is the thing
//! that has now failed four times in this codebase. This workspace already gates
//! `query!`/`query_as!` from source for the same reason (design-backend.md §6.1).
//!
//! It is also narrowly scoped rather than a general "no `to_string` on errors"
//! rule, which would be unmaintainable. The gate asserts one fact:
//!
//! > every `.commit()` in shipping code either propagates with a bare `?`, or is
//! > mapped by something that names `DbError::from`.
//!
//! A bare `?` is safe **by exhaustion**: `?` needs `From<sqlx::Error>` for the
//! function's error type, and this workspace contains exactly two such impls —
//! `DbError`'s, and `AuthError`'s, which delegates to `DbError::from`. That is
//! asserted below so the exhaustion argument cannot silently expire.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

/// The directories that ship. Tests and `xtask` are deliberately excluded:
/// nothing they write reaches a response body.
const SHIPPING: [&str; 2] = ["crates", "src"];

/// A `commit()` mapper is safe when it names one of these.
///
/// Every entry is either `DbError::from` itself or a named helper whose whole
/// body is a call to it. The helpers are listed rather than inlined so that this
/// list *is* the review: adding a name here is the moment somebody has to look
/// at what that helper does.
///
/// **A bare `?` is deliberately not in this list.** It is safe, but it is safe
/// for a different reason — see [`is_safe`], and the false green documented
/// there.
const SANCTIONED: [&str; 5] = [
    // The conversion itself; covers `DbError::from` and `tp_db::DbError::from`.
    "DbError::from",
    // `tp-api/src/extract/idempotency.rs` — `ApiError::from(DbError::from(e))`.
    "commit_failed",
    // `tp-app/src/services/mailbox_oauth.rs` — the two tenant-visible ones.
    "commit_failure",
    "storage_commit",
    // `tp-app/src/jobs/*` — `map_db` composes on top of a `DbError`.
    "map_db",
];

/// Is this `commit()`'s error handled safely?
///
/// Two shapes, and they are checked in this order for a reason.
///
/// 1. **There is a `map_err`.** Then the closure decides what the error becomes,
///    and it must name something in [`SANCTIONED`].
/// 2. **There is no `map_err`.** Then the only thing that can consume the
///    `sqlx::Error` is `?`, which needs `From<sqlx::Error>` for the enclosing
///    function's error type — and every such impl in this workspace routes
///    through `DbError::from`. Safe by exhaustion, pinned by
///    [`only_two_from_sqlx_error_impls_exist_and_both_route_through_db_error`].
///
/// # The false green this shape exists to avoid
///
/// The first version of this gate put `"?"` in `SANCTIONED` and asked only
/// "does the window contain any sanctioned string". Every offender ends
/// `.map_err(|error| …)?;` — so the `?` matched, and the gate passed against the
/// exact defect it was written for. It was caught by reintroducing the original
/// `analytics_rollup.rs` line and watching the test stay green.
///
/// So the `?` exemption is now conditional on there being no `map_err` at all,
/// which is what actually makes it true. A gate that has never been observed to
/// fail is not evidence of anything.
fn is_safe(window: &str) -> bool {
    if window.contains("map_err") {
        return SANCTIONED.iter().any(|safe| window.contains(safe));
    }
    true
}

fn backend_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rust_sources(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name == "target") {
                    continue;
                }
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Strip `//` comments so a doc comment quoting the unsafe spelling — this file
/// quotes it three times, and so do the fixes — is not read as code.
fn code_only(line: &str) -> &str {
    line.split_once("//").map_or(line, |(code, _)| code)
}

// ── the roster, and the walk that keeps it honest ───────────────────────────

/// The five field names the map is derived from.
///
/// Chosen from the wire, not from the errors: these are what a response body
/// calls the place it puts a failure. Widening this list is a legitimate thing
/// to do — and it will fail [`the_sink_roster_is_exactly_what_the_grep_that_built_it_finds`]
/// with the new fields listed, which is the point.
const SINK_FIELDS: [&str; 5] = [
    "error",
    "last_error",
    "failure_reason",
    "reason_detail",
    "error_detail",
];

/// The directory the roster is derived from, relative to the backend root.
const SINK_DIR: &str = "crates/tp-api/src/v1";

/// What was found to feed a surface, when somebody traced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fed {
    /// A `DbError`'s `Display` can reach this field. These are the surfaces the
    /// whole invariant exists for.
    DbError,
    /// Traced to its writer, and nothing that becomes a `DbError` reaches it.
    No,
    /// Matches the walk but is not a response body at all — an inbound
    /// parameter. Recorded rather than dropped, so the exclusion is a decision
    /// somebody made once instead of one every reader re-derives.
    NotASink,
}

/// **The map.** Every `pub` field in [`SINK_DIR`] named in [`SINK_FIELDS`],
/// with what feeds it.
///
/// Ordered by `(file, type, field)`, which is the order the walk produces.
///
/// The verdict column is a human's, and always will be — no test can trace a
/// column back to its writer. What [`the_sink_roster_is_exactly_what_the_grep_that_built_it_finds`]
/// guarantees is narrower and is the thing that actually failed: **no field can
/// be here without a verdict, and none can be added without one.**
const ROSTER: [(&str, &str, &str, Fed); 20] = [
    // `ModelError::Failed` only.
    ("ai.rs", "PreviewUnitView", "error", Fed::No),
    // `import_row.reason_detail`: `csv::Error` from the parser, plus authored
    // literals for the plan-limit and duplicate-identity drops in
    // `jobs/lead_import.rs`. The duplicate one interpolates a **constraint
    // name** out of `DbError::Conflict`, which `tp-db`'s
    // `every_db_error_variant_is_classified_for_server_text` classifies as
    // `Carries::ConstraintName` — an identifier this repo's migrations chose,
    // never a value out of a row.
    ("imports.rs", "ImportRowView", "reason_detail", Fed::No),
    // `import_batch.failure_reason`, whose only writer — `repo::import_batch::fail`
    // — has **zero callers**. The column is dead, and this is where that is
    // written down.
    ("imports.rs", "ImportView", "failure_reason", Fed::No),
    // `job.last_error`, `Permission::JobRead`. The sink the invariant was built
    // for, and the one the `commit()` gate above was written for.
    ("jobs.rs", "JobView", "error", Fed::DbError),
    // Same column as `imports.rs::ImportRowView.reason_detail`; a second view
    // over `import_row`.
    ("leads.rs", "ImportRowView", "reason_detail", Fed::No),
    // Inbound `IntoParams`, not a response: the provider's own refusal code,
    // deserialised off the OAuth callback query string. Nothing writes it.
    ("mailbox_oauth.rs", "CallbackQuery", "error", Fed::NotASink),
    // A closed set of authored codes (`provider_denied`, `storage_failed`, …),
    // listed on the field's own doc.
    ("mailbox_oauth.rs", "ResultResponse", "error", Fed::No),
    // `mailbox_oauth_state.error_detail`, written by `Failure::detail` in
    // `services/mailbox_oauth.rs`. One of the two live `commit()` leaks.
    (
        "mailbox_oauth.rs",
        "ResultResponse",
        "error_detail",
        Fed::DbError,
    ),
    // `CredentialFailure::storage` discards the `DbError` it is handed.
    (
        "mailboxes.rs",
        "BulkRowOutcomeView",
        "error_detail",
        Fed::No,
    ),
    // `mailbox_status_transition.reason_detail`. All five `record_transition`
    // call sites pass an authored literal, an operator-supplied reason, or a
    // probe outcome code (`jobs/mailbox_probe.rs` → `outcome.outcome`).
    (
        "mailboxes.rs",
        "TimelineEntryView",
        "reason_detail",
        Fed::No,
    ),
    // `notification_delivery.error`, read under `Permission::WorkspaceRead` —
    // which every workspace role holds. The widest of the four.
    ("notifications.rs", "DeliveryView", "error", Fed::DbError),
    // `VerificationError::NoAdapter`, or the vendor adapter's own failure from
    // `services/verification.rs::test_provider`. An HTTP answer, not a query.
    ("providers.rs", "TestProviderResponse", "error", Fed::No),
    // `job.last_error` again, through the queue view.
    ("queue.rs", "QueueItem", "last_error", Fed::DbError),
    // The ViceVox action response supplies `PostFailure.code` over HTTP.
    ("remote.rs", "SocialPost", "error", Fed::No),
    // `tracking_domain.cert_last_error` — which has **no writer anywhere**.
    (
        "tracking_domains.rs",
        "CertificateView",
        "last_error",
        Fed::No,
    ),
    // Resolver verdicts only.
    ("tracking_domains.rs", "CheckView", "error", Fed::No),
    // `tracking_domain.verification_failure_reason`, written from the DNS
    // verdicts composed by `services/tracking_domain.rs` — authored `format!`s
    // over observed record values.
    (
        "tracking_domains.rs",
        "VerificationView",
        "failure_reason",
        Fed::No,
    ),
    // A copy of `webhooks.rs::DeliveryView.error`.
    ("webhooks.rs", "DeadLetterView", "last_error", Fed::No),
    // `url`, `reqwest` and `MailError` only.
    ("webhooks.rs", "DeliveryView", "error", Fed::No),
    // The synchronous test delivery, same producer as `DeliveryView.error`.
    ("webhooks.rs", "TestDeliveryResponse", "error", Fed::No),
];

/// The type a field is declared in, when this line declares one.
fn type_declared_here(code: &str) -> Option<&str> {
    let rest = [
        "pub struct ",
        "pub enum ",
        "pub(crate) struct ",
        "pub(crate) enum ",
        "pub(super) struct ",
        "pub(super) enum ",
        "struct ",
        "enum ",
    ]
    .into_iter()
    .find_map(|prefix| code.strip_prefix(prefix))?;
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    rest.get(..end).filter(|ident| !ident.is_empty())
}

/// Run the walk the map is built from: `(file, type, field)` for every `pub`
/// field in [`SINK_DIR`] whose name is in [`SINK_FIELDS`].
///
/// Deliberately **not** line numbers. The previous table carried them, they went
/// stale within one edit of every file it named, and a roster that goes red when
/// somebody adds a doc comment is a roster people delete.
fn walk_sink_fields() -> Vec<(String, String, String)> {
    let root = backend_root();
    let mut found = Vec::new();

    for file in rust_sources(&root.join(SINK_DIR)) {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let text = std::fs::read_to_string(&file).expect("a source file this test just listed");
        let mut current = String::new();
        for line in text.lines() {
            let code = code_only(line).trim();
            if let Some(ident) = type_declared_here(code) {
                ident.clone_into(&mut current);
            }
            let Some(rest) = code.strip_prefix("pub ") else {
                continue;
            };
            let Some((field, _)) = rest.split_once(':') else {
                continue;
            };
            let field = field.trim();
            if SINK_FIELDS.contains(&field) {
                found.push((name.clone(), current.clone(), field.to_owned()));
            }
        }
    }
    found.sort();
    found
}

/// The map cannot silently undercount again.
///
/// # Why this test and not the table
///
/// The table this replaced said "thirteen surfaces, not the nine any previous
/// pass counted" and named the grep it came from. Six `pub` fields were
/// missing from the table and a seventh was
/// excluded without saying so — and every one of them was found later by
/// somebody re-running the grep by hand, which is the method the map exists to
/// replace.
///
/// A table is a claim about the code, maintained by whoever remembers. This is
/// the same claim, checked. The difference showed up the first time it was
/// checked.
///
/// # What it does and does not prove
///
/// It proves that [`ROSTER`] names exactly the fields the walk finds, so a new
/// error-bearing response field cannot reach the wire without somebody writing
/// down what feeds it. It proves **nothing** about the verdicts: `Fed::No` is a
/// human's trace, and stays one. The verdicts are load-bearing where they say
/// `Fed::DbError`, and those four are what
/// [`the_db_error_displays_that_reach_a_tenant_carry_no_server_text`] is about.
#[test]
fn the_sink_roster_is_exactly_what_the_grep_that_built_it_finds() {
    let found = walk_sink_fields();

    let mut expected: Vec<(String, String, String)> = ROSTER
        .iter()
        .map(|(file, ty, field, _)| ((*file).to_owned(), (*ty).to_owned(), (*field).to_owned()))
        .collect();
    expected.sort();

    let missing: Vec<&(String, String, String)> =
        expected.iter().filter(|e| !found.contains(e)).collect();
    let extra: Vec<&(String, String, String)> =
        found.iter().filter(|f| !expected.contains(f)).collect();

    let render = |entries: &[&(String, String, String)]| -> String {
        entries
            .iter()
            .map(|(file, ty, field)| format!("  {file}  {ty}.{field}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    assert!(
        missing.is_empty() && extra.is_empty(),
        "the sink roster and the walk that built it disagree.\n\n\
         IN `ROSTER`, NOT IN `{SINK_DIR}` (deleted or renamed — drop the row):\n{}\n\n\
         IN `{SINK_DIR}`, NOT IN `ROSTER` (this is the one that matters):\n{}\n\n\
         A new `pub {SINK_FIELDS:?}`-named field is a new place a failure reaches a \
         client. Trace it backwards to its writer and add a row to `ROSTER` saying \
         what feeds it — `Fed::DbError` if a `DbError`'s `Display` can reach it, \
         `Fed::No` if you traced it and it cannot, `Fed::NotASink` if it is inbound.\n\n\
         Do not \"fix\" this by widening the roster without tracing. The map's only \
         previous failure was an undercount that everybody assumed somebody else had \
         checked: it claimed thirteen surfaces from a grep that returned nineteen, and \
         the six it dropped were each cleared, later, by reading.\n\n\
         The walk found {} fields; `ROSTER` has {}.",
        render(&missing),
        render(&extra),
        found.len(),
        ROSTER.len(),
    );

    assert_eq!(
        ROSTER
            .iter()
            .filter(|entry| entry.3 == Fed::DbError)
            .count(),
        4,
        "the number of roster surfaces a `DbError` can reach has changed. That is not \
         automatically wrong — it is the count the rest of this file argues about, and \
         `the_db_error_displays_that_reach_a_tenant_carry_no_server_text` names it, so \
         update both together.\n\n\
         Four, not the six sinks the prose counts: the job history payload and the \
         problem document's `detail` are also `DbError`-fed and are deliberately \
         outside `ROSTER`, because the walk cannot see them. If that gap ever stops \
         being explained at the top of this file, close it by hand."
    );
}

/// The gate.
///
/// For every `.commit()` in shipping code, the next few lines must name
/// something in [`SANCTIONED`]. Four lines is the window because `rustfmt`
/// breaks the longest sanctioned form —
/// `.map_err(|error| CredentialFailure::storage(tp_db::DbError::from(error)))?`
/// — across at most three.
#[test]
fn every_commit_routes_its_raw_sqlx_error_through_db_error_from() {
    let root = backend_root();
    let mut offenders: Vec<String> = Vec::new();
    let mut checked = 0_usize;

    for dir in SHIPPING {
        for file in rust_sources(&root.join(dir)) {
            let text = std::fs::read_to_string(&file).expect("a source file this test just listed");
            let lines: Vec<&str> = text.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if !code_only(line).contains(".commit()") {
                    continue;
                }
                checked += 1;
                let end = lines.len().min(index.saturating_add(4));
                let window: String = lines[index..end].iter().map(|l| code_only(l)).collect();
                if is_safe(&window) {
                    continue;
                }
                let relative = file.strip_prefix(&root).unwrap_or(&file).display();
                offenders.push(format!(
                    "  {relative}:{}\n      {}",
                    index.saturating_add(1),
                    window.trim()
                ));
            }
        }
    }

    assert!(
        checked > 60,
        "this gate found only {checked} `.commit()` calls in {SHIPPING:?}. There were 100+ \
         when it was written, so either the walk is broken or the transactions moved — \
         and a source gate that has stopped finding its subject is a false green, which \
         is the failure mode this whole file exists to avoid"
    );

    assert!(
        offenders.is_empty(),
        "a `commit()` whose error is not routed through `DbError::from`.\n\n{}\n\n\
         `PgTransaction::commit` returns a raw `sqlx::Error`, **not** a `DbError`. \
         `sqlx::Error::Database`'s `Display` is \"error returned from database: {{0}}\" \
         over the `PgDatabaseError`, which renders `db.message()` — the table it \
         refused, the constraint it tripped. Stringifying it puts PostgreSQL's own \
         words wherever that error goes, and in two measured cases that was a tenant: \
         `job.last_error` (`v1/jobs.rs:191`, `Permission::JobRead`) and \
         `mailbox_oauth_state.error_detail` (`v1/mailbox_oauth.rs:414`).\n\n\
         The line above almost certainly looks identical to the `map_err`s around it. \
         Those are handed a `DbError`, whose `Display` is guaranteed to carry no \
         server text; this one is not. That is the entire bug, and it is why this is \
         a gate and not a review comment.\n\n\
         Fix: `.map_err(tp_db::DbError::from)?`, or a named helper that calls it — and \
         add that helper to `SANCTIONED` in this file.",
        offenders.join("\n")
    );
}

/// The premise the bare-`?` exemption rests on.
///
/// `.commit().await?` is safe because `?` requires `From<sqlx::Error>` for the
/// enclosing function's error type, and every such impl in this workspace routes
/// through `DbError::from`. That is an argument by exhaustion over the whole
/// workspace, so it expires the moment somebody writes a third one — most
/// plausibly `impl From<sqlx::Error> for JobError`, which would let a raw
/// `sqlx::Error` reach `job.last_error` through a bare `?` with no `map_err`
/// anywhere for the gate above to inspect.
#[test]
fn only_two_from_sqlx_error_impls_exist_and_both_route_through_db_error() {
    let root = backend_root();
    let mut impls: Vec<String> = Vec::new();

    for dir in SHIPPING {
        for file in rust_sources(&root.join(dir)) {
            let text = std::fs::read_to_string(&file).expect("a source file this test just listed");
            for (index, line) in text.lines().enumerate() {
                let code = code_only(line);
                if code.contains("impl From<sqlx::Error> for") {
                    let relative = file.strip_prefix(&root).unwrap_or(&file).display();
                    impls.push(format!(
                        "{relative}:{} {}",
                        index.saturating_add(1),
                        code.trim()
                    ));
                }
            }
        }
    }
    impls.sort();

    let mut named: Vec<&str> = impls
        .iter()
        .map(|entry| {
            entry
                .rsplit("for ")
                .next()
                .unwrap_or("")
                .trim_end_matches('{')
                .trim()
        })
        .collect();
    named.sort_unstable();

    assert_eq!(
        named,
        ["AuthError", "DbError"],
        "the set of `From<sqlx::Error>` impls has changed. Found:\n  {}\n\n\
         A bare `.commit().await?` is only safe because every conversion available \
         to `?` routes through `DbError::from` — `DbError`'s own, and `AuthError`'s, \
         whose body is `Self::Db(DbError::from(error))`. A new impl that renders the \
         `sqlx::Error` instead would carry the server's message into whatever that \
         error type feeds, and `every_commit_routes_its_raw_sqlx_error_through_db_error_from` \
         would not see it: there is no `map_err` to read.\n\n\
         If the new impl is correct, route it through `DbError::from` and add it here \
         with the sink it feeds written down.",
        impls.join("\n  ")
    );
}

/// The invariant every `DbError`-fed sink in the map depends on, asserted from
/// outside `tp-db` — i.e. through exactly the API the sinks use.
///
/// `tp-db`'s own
/// `error::tests::every_db_error_variant_is_classified_for_server_text` is the
/// authority, because its `match` is exhaustive and a new variant stops it
/// compiling. This is the downstream half: `DbError` is `#[non_exhaustive]`, so
/// nothing out here can enumerate it, and what a sink can check is that the
/// variants it actually receives render safely.
#[test]
fn the_db_error_displays_that_reach_a_tenant_carry_no_server_text() {
    let inner = sqlx::Error::WorkerCrashed.to_string();
    for error in [
        tp_db::DbError::Sql(sqlx::Error::WorkerCrashed),
        tp_db::DbError::from(sqlx::Error::WorkerCrashed),
        tp_db::DbError::Config("an authored literal"),
    ] {
        let rendered = error.to_string();
        assert!(
            !rendered.contains(&inner),
            "a `DbError` `Display` carried the wrapped driver error's own text. The four \
             `Fed::DbError` rows of `ROSTER` — plus the job history payload and the \
             problem document's `detail`, which the walk cannot see — are verbatim \
             passthroughs of this string. Got {rendered}"
        );
    }
}

/// `DbError::Config`'s payload is `&'static str`, and this is the compile-time
/// half of that stated as a runtime fact so it is visible from the sink side.
///
/// The point of the change is negative — `Config(format!(…))`,
/// `Config(error.to_string())` and `Config(db.message())` no longer type-check —
/// and a test cannot assert that something does not compile. What it can assert
/// is the consequence: whatever `Config` holds was authored in this workspace,
/// so it is stable text rather than something the server composed.
#[test]
fn a_config_payload_is_authored_text_and_survives_a_round_trip_unchanged() {
    const AUTHORED: &str = "the advisory lock was already released";
    assert_eq!(
        tp_db::DbError::Config(AUTHORED).to_string(),
        AUTHORED,
        "`Config`'s `Display` is its whole payload, which is what makes the payload's \
         type the safety argument. If this variant grew a prefix or a wrapper, the \
         `&'static str` no longer tells you what a tenant reads"
    );
}

/// The reachability argument that keeps `DbError::Unreachable`'s `String` safe,
/// pinned from source so it cannot expire silently.
///
/// # The claim, and how it was wrong
///
/// `tp-db`'s own doc said `Unreachable` had **one** construction site,
/// `From<sqlx::Error>`'s `io.kind().to_string()` — a closed set of `std`
/// labels. There are **three**, and the other two stringify a raw
/// `sqlx::Error`:
///
/// ```text
/// tp-db/src/migrate.rs   DbError::Unreachable { detail: error.to_string() }
/// tp-db/src/pool.rs      DbError::Unreachable { detail: format!("… {error}") }
/// ```
///
/// `PgConnection::connect` and `PgPool` construction can both fail with
/// `sqlx::Error::Database` — a refused password, a database that does not exist
/// — and that `Display` renders `db.message()` verbatim. So `Unreachable`'s
/// `Display` can carry the server's own words, which is precisely what the
/// invariant at the top of this file says no variant does.
///
/// It is not a leak, and the reason is **reachability**: `migrate::connect_direct`
/// is private to `crate::migrate`, whose entry points run from the `outhey
/// migrate` CLI and `main.rs`'s auto-migrate step, and `pool::connect` has one
/// caller in the whole workspace — `src/cli/run.rs`, which builds the pool
/// before the router exists. Neither can be reached from a job handler, a
/// service or a repo, so neither can write `job.last_error`,
/// `notification_delivery.error` or `mailbox_oauth_state.error_detail`.
///
/// # Why that argument needs a gate and `Migration`'s does not
///
/// `DbError::Migration` is protected by *construction*: every constructor is in
/// `crate::migrate` and the variant is `#[from] MigrationError`, so a new
/// producer has to be a new `MigrationError`. `Unreachable` is a plain struct
/// variant that anything in the workspace can build in one line, in a job
/// handler, out of anything that implements `Display`. Its safety is one
/// sentence about who calls two functions — the weakest kind of argument in
/// this file, and the kind that expires without anybody noticing.
///
/// So this fixes the **file roster**, not a line count: a file that starts
/// naming this variant is a file somebody has to look at. It is deliberately
/// coarser than the `commit()` gate above, because the hazard is coarser — the
/// question is not "is this line spelled right" but "should this code be
/// dealing in `Unreachable` at all".
#[test]
fn db_error_unreachable_is_only_named_where_no_tenant_is_listening() {
    /// Every shipping file allowed to name `DbError::Unreachable`, with what it
    /// does with it. Paths are relative to `backend/`.
    const ROSTER: [(&str, &str); 8] = [
        (
            "crates/tp-api/src/error.rs",
            "matches it, to answer 503 rather than 500; plus one test fixture",
        ),
        (
            "crates/tp-api/src/middleware/rate_limit.rs",
            "a test fixture for `Unavailable::classify`; constructs nothing shipping",
        ),
        (
            "crates/tp-api/src/v1/billing.rs",
            "`db_shape` clones an existing `detail` through. Carries nothing new: the \
             value it copies was already built by one of the three sites below",
        ),
        (
            "crates/tp-app/src/scheduler/lock.rs",
            "matches it, to decide whether a tick lost the database",
        ),
        (
            "crates/tp-db/src/error.rs",
            "CONSTRUCTS — `From<sqlx::Error>`'s `Io` arm, `io.kind().to_string()`. \
             The only one a request can ever see, and the only one whose payload is a \
             closed set. Plus `is_unavailable` and test fixtures",
        ),
        (
            "crates/tp-db/src/migrate.rs",
            "CONSTRUCTS from a RAW `sqlx::Error` — `connect_direct`, private to \
             `crate::migrate`, CLI and startup only",
        ),
        (
            "crates/tp-db/src/pool.rs",
            "CONSTRUCTS from a RAW `sqlx::Error` — `connect`, whose single caller is \
             `src/cli/run.rs`, before the router exists",
        ),
        (
            "crates/tp-db/src/queue/archive.rs",
            "matches it, to decide whether a sweep lost the database",
        ),
    ];

    let root = backend_root();
    let mut found: Vec<String> = Vec::new();

    for dir in SHIPPING {
        for file in rust_sources(&root.join(dir)) {
            let text = std::fs::read_to_string(&file).expect("a source file this test just listed");
            let names = text.lines().any(|line| {
                let code = code_only(line);
                code.contains("DbError::Unreachable") || code.contains("Self::Unreachable")
            });
            if !names {
                continue;
            }
            let relative = file
                .strip_prefix(&root)
                .unwrap_or(&file)
                .display()
                .to_string()
                .replace('\\', "/");
            found.push(relative);
        }
    }
    found.sort();

    // `Self::Unreachable` is only `DbError`'s inside `tp-db/src/error.rs`; other
    // enums in this workspace have an `Unreachable` variant too
    // (`services::billing_prices::PriceOutcome`, `services::mailbox::ProbeVerdict`),
    // and they are spelled with their own type name, so they do not match.
    let mut expected: Vec<String> = ROSTER.iter().map(|(path, _)| (*path).to_owned()).collect();
    expected.sort();

    assert_eq!(
        found,
        expected,
        "the set of shipping files that name `DbError::Unreachable` has changed.\n\n\
         Roster:\n{}\n\n\
         This variant's `String` is safe by a REACHABILITY argument: two of its three \
         construction sites stringify a raw `sqlx::Error`, whose `Display` renders the \
         server's own message, and they are safe only because nothing serving a request \
         can call them. A new file naming this variant is either a new match (fine — add \
         it here) or a new construction site (look hard: if it can be reached from a job \
         handler, a service or a repo, the server's words now reach `job.last_error`).\n\n\
         The three that construct are `tp-db/src/error.rs` (safe: `io.kind()`), \
         `tp-db/src/migrate.rs` and `tp-db/src/pool.rs` (raw `sqlx::Error`, startup \
         only). See `DbError`'s \
         `tests::the_two_remaining_string_payloads_are_deliberately_still_strings`.",
        ROSTER
            .iter()
            .map(|(path, what)| format!("  {path}\n      {what}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
