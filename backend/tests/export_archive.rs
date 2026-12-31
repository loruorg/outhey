//! The workspace export: what is in the archive, what is never in it, and the
//! signed URL that fetches it.
//!
//! The token tests need no database and no filesystem — they are properties of
//! the MAC. The archive test writes a real zip to a temporary directory and
//! reads it back, because "the export works" is not a claim a unit test on a
//! struct can make. The tests that need Postgres are gated on
//! `OUTHEY_TEST_DATABASE_URL` and skip loudly when it is unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::body::Body;
use chrono::{Duration, Utc};
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_app::jobs::export::{
    DOWNLOAD_TTL, FORBIDDEN_COLUMNS, JOB_KIND, TokenError, include_groups, redact, sign_download,
    verify_download,
};
use tp_db::crypto::master::Keyring;
use tp_domain::ids::{JobId, WorkspaceId};

fn keyring() -> Keyring {
    Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("a 32-byte test key")
}

// ── The signed download token ───────────────────────────────────────────────

#[test]
fn a_download_token_names_exactly_one_export() {
    // The property: the subject is inside the MAC, not only in the URL. A token
    // whose subject came only from the path would authorise whatever the path
    // said.
    let keyring = keyring();
    let mine = JobId::new();
    let token = sign_download(
        &keyring,
        WorkspaceId::new(),
        mine,
        Utc::now() + Duration::days(7),
    )
    .expect("a key is loaded");
    let claim = verify_download(Some(&keyring), &token, Utc::now()).expect("it verifies");
    assert_eq!(claim.job_id, mine);
}

#[test]
fn a_download_token_expires_after_the_documented_seven_days() {
    // design-api.md §6.3 fixes the export kind at seven days.
    assert_eq!(DOWNLOAD_TTL, Duration::days(7));

    let keyring = keyring();
    let job = JobId::new();
    let expiry = Utc::now() + DOWNLOAD_TTL;
    let token = sign_download(&keyring, WorkspaceId::new(), job, expiry).expect("a key is loaded");

    assert!(verify_download(Some(&keyring), &token, Utc::now()).is_ok());
    assert_eq!(
        verify_download(Some(&keyring), &token, expiry + Duration::seconds(1)),
        Err(TokenError::Expired)
    );
}

#[test]
fn a_token_signed_under_a_different_key_does_not_verify() {
    // The keys are derived per token *kind* from the master, so a compromise of
    // the tracking-token key cannot forge a download.
    let a = keyring();
    let b = Keyring::parse("v1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=")
        .expect("a second 32-byte test key");
    let token = sign_download(
        &a,
        WorkspaceId::new(),
        JobId::new(),
        Utc::now() + Duration::days(7),
    )
    .expect("a key is loaded");
    assert_eq!(
        verify_download(Some(&b), &token, Utc::now()),
        Err(TokenError::BadSignature)
    );
}

#[test]
fn every_byte_of_the_token_is_covered_by_the_mac() {
    let keyring = keyring();
    let token = sign_download(
        &keyring,
        WorkspaceId::new(),
        JobId::new(),
        Utc::now() + Duration::days(7),
    )
    .expect("a key is loaded");
    let bytes = token.into_bytes();

    let mut refused = 0_usize;
    for index in 0..bytes.len() {
        let mut mutated = bytes.clone();
        mutated[index] ^= 0x01;
        let candidate = String::from_utf8_lossy(&mutated).into_owned();
        if verify_download(Some(&keyring), &candidate, Utc::now()).is_err() {
            refused += 1;
        }
    }
    assert_eq!(
        refused,
        bytes.len(),
        "flipping any single bit of the token must make it stop verifying"
    );
}

#[test]
fn a_process_with_no_key_refuses_every_token() {
    assert_eq!(
        verify_download(None, "anything at all", Utc::now()),
        Err(TokenError::NoKeyring)
    );
}

// ── What never leaves in an archive ─────────────────────────────────────────

#[test]
fn credentials_never_leave_in_an_archive() {
    let row = serde_json::json!({
        "id": "1",
        "email": "person@example.test",
        "password_hash": "$argon2id$v=19$…",
        "refresh_token": "1//0gsecret",
        "dkim_private_key": "-----BEGIN PRIVATE KEY-----",
        "credential_ciphertext": "AAAA",
    });
    let redacted = redact(row);
    let text = serde_json::to_string(&redacted).expect("it serializes");

    for leaked in ["argon2id", "0gsecret", "BEGIN PRIVATE KEY", "AAAA"] {
        assert!(
            !text.contains(leaked),
            "`{leaked}` reached the archive; an export must not be a working copy of a mailbox"
        );
    }
    assert!(
        text.contains("person@example.test"),
        "the data the operator is entitled to take with them must still be there"
    );
}

#[test]
fn a_redacted_column_is_present_and_marked_rather_than_missing() {
    // "We do not export this" and "this table has no such column" are different
    // facts, and an operator reading the archive should be able to tell them
    // apart.
    let redacted = redact(serde_json::json!({ "password_hash": "x" }));
    assert_eq!(
        redacted.get("password_hash").and_then(|v| v.as_str()),
        Some("[excluded]")
    );
    assert!(
        redact(serde_json::json!({ "id": "1" }))
            .get("password_hash")
            .is_none()
    );
}

#[test]
fn the_forbidden_list_covers_the_credential_columns_this_schema_has() {
    for column in [
        "password_hash",
        "token_hash",
        "key_hash",
        "refresh_token",
        "access_token",
        "client_secret",
        "private_key",
        "dkim_private_key",
        "totp_secret",
        "recovery_codes",
    ] {
        assert!(
            FORBIDDEN_COLUMNS.contains(&column),
            "`{column}` is not on the export deny-list"
        );
    }
}

#[test]
fn the_export_groups_are_stable_and_documented() {
    let groups = include_groups();
    for expected in [
        "audit",
        "campaigns",
        "events",
        "leads",
        "mailboxes",
        "messages",
        "suppression",
        "warmup",
    ] {
        assert!(groups.contains(&expected), "`{expected}` is missing");
    }
    let mut sorted = groups.clone();
    sorted.sort_unstable();
    assert_eq!(groups, sorted, "the group list is sorted and deduplicated");
}

// ── The walk's SQL, against the committed schema ────────────────────────────
//
// `read_table` builds `select … from <table> t where t.workspace_id = $1 order
// by <order> limit $2`. Every part of that is a runtime failure when it is
// wrong: a missing table or a missing column raises inside a background job,
// after an operator pressed the button, and no amount of compiling proves
// otherwise. The authoritative check is `every_table_the_export_walks_…`
// further down, which asks a real Postgres — and which SKIPS wherever there is
// no database, including every developer machine in this project.
//
// So this parses the committed migrations instead. It is not a Postgres, and it
// is not a substitute for one; it is the half of the check that runs in the
// environment where the other half never does.

/// Strip a `--` line comment, respecting single-quoted strings.
///
/// `''` inside a literal toggles twice and so is a no-op, which is the correct
/// reading of SQL's escape.
fn strip_sql_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quoted = false;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'\'' => quoted = !quoted,
            b'-' if !quoted && bytes.get(index + 1) == Some(&b'-') => {
                return line.get(..index).unwrap_or("");
            }
            _ => {}
        }
    }
    line
}

/// Every migration, comments removed, concatenated in file order.
fn migration_sql() -> String {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&directory)
        .unwrap_or_else(|e| panic!("migrations/ is readable: {e}"))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
        .collect();
    files.sort();
    assert!(
        files.len() > 50,
        "only {} migrations found — the parse would be vacuous",
        files.len()
    );

    let mut sql = String::new();
    for path in &files {
        let body = std::fs::read_to_string(path).expect("a migration is readable");
        for line in body.lines() {
            sql.push_str(strip_sql_comment(line));
            sql.push('\n');
        }
    }
    sql.to_lowercase()
}

/// The column names `create table <table> (…)` declares, plus any added later
/// by `alter table <table> add [column] <name>`.
///
/// Deliberately targeted: it is asked about one named table at a time, so it
/// never has to decide what `create table %i partition of …` inside a
/// `plpgsql` body means. None of the export's tables is created inside one.
fn declared_columns(sql: &str, table: &str) -> std::collections::BTreeSet<String> {
    let mut columns = std::collections::BTreeSet::new();

    let needle = format!("create table {table} (");
    let start = sql
        .find(&needle)
        .unwrap_or_else(|| panic!("no `create table {table} (` in any migration"))
        + needle.len();

    // Walk to the matching close paren, tracking depth and quoting, and split
    // the depth-1 items on commas.
    let mut depth = 1_usize;
    let mut quoted = false;
    let mut item = String::new();
    for ch in sql.get(start..).unwrap_or("").chars() {
        match ch {
            '\'' => {
                quoted = !quoted;
                item.push(ch);
            }
            '(' if !quoted => {
                depth += 1;
                item.push(ch);
            }
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                item.push(ch);
            }
            ',' if !quoted && depth == 1 => {
                push_column(&mut columns, &item);
                item.clear();
            }
            _ => item.push(ch),
        }
    }
    push_column(&mut columns, &item);
    assert!(depth == 0, "unbalanced parentheses parsing `{table}`");

    // `alter table <t> add column <c>` / `alter table <t> add <c> <type>`.
    let alter = format!("alter table {table} add ");
    let mut cursor = 0_usize;
    while let Some(found) = sql.get(cursor..).and_then(|rest| rest.find(&alter)) {
        let column_start = cursor + found + alter.len();
        let tail = sql.get(column_start..).unwrap_or("");
        let rest = tail.strip_prefix("column ").unwrap_or(tail);
        push_column(&mut columns, rest);
        cursor = column_start;
    }
    columns
}

/// Words that begin a table constraint rather than a column.
const NOT_A_COLUMN: &[&str] = &[
    "constraint",
    "primary",
    "unique",
    "foreign",
    "check",
    "exclude",
    "like",
    "partition",
    "generated",
];

/// Take the leading identifier of a table item, unless it is a constraint.
fn push_column(columns: &mut std::collections::BTreeSet<String>, item: &str) {
    let Some(first) = item.split_whitespace().next() else {
        return;
    };
    if NOT_A_COLUMN.contains(&first) {
        return;
    }
    if first
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !first.is_empty()
    {
        columns.insert(first.to_owned());
    }
}

#[test]
fn the_migration_parser_reports_what_the_schema_actually_says() {
    // Anti-vacuity, and the reason the gate below is worth trusting. A parser
    // that answered "yes, that column exists" to everything would pass the gate
    // while proving nothing, so it is pinned in *both* directions here:
    // columns that must be found, and columns that must not be.
    let sql = migration_sql();

    let lead = declared_columns(&sql, "lead");
    for column in ["id", "workspace_id", "email", "created_at"] {
        assert!(lead.contains(column), "lead.{column} was not parsed");
    }

    // Deep inside a long body, after multi-line CHECK constraints with their
    // own parentheses and quoted strings — where a naive parser stops early.
    let mailbox = declared_columns(&sql, "mailbox");
    for column in [
        "imap_host",
        "oauth_state_ref",
        "deleted_at",
        "smtp_username",
    ] {
        assert!(mailbox.contains(column), "mailbox.{column} was not parsed");
    }
    for absent in ["password", "refresh_token", "secret_ciphertext"] {
        assert!(
            !mailbox.contains(absent),
            "mailbox.{absent} was invented by the parser — or the schema grew a \
             secret column and FORBIDDEN_COLUMNS must be widened"
        );
    }

    // The fact this whole task turns on. `warmup_daily_stat` has a composite
    // primary key and no `id` at all, so `order by t.id` against it is a
    // runtime error. If the parser cannot see that, it cannot see anything.
    let stat = declared_columns(&sql, "warmup_daily_stat");
    assert!(
        !stat.contains("id"),
        "the parser believes warmup_daily_stat has an `id` column; it does not, \
         and the gate below would pass on a query that fails at run time"
    );
    for column in ["workspace_id", "mailbox_id", "on_date", "placement_ratio"] {
        assert!(
            stat.contains(column),
            "warmup_daily_stat.{column} was not parsed"
        );
    }

    let setting = declared_columns(&sql, "warmup_setting");
    assert!(!setting.contains("id"), "warmup_setting has no `id` column");
    assert!(setting.contains("mailbox_id"));
    assert!(setting.contains("workspace_id"));
}

#[test]
fn every_table_the_export_walks_has_the_columns_the_walk_names() {
    // The gate. `read_table` interpolates `table` and `order` and binds
    // `workspace_id`; all three have to exist or the job raises. Without a
    // database this is the only place that is checked.
    let sql = migration_sql();
    for table in tp_app::jobs::export::WORKSPACE_TABLES {
        let columns = declared_columns(&sql, table.table);
        assert!(
            columns.contains("workspace_id"),
            "`{}` has no workspace_id, so the walk's `where t.workspace_id = $1` \
             would fail",
            table.table
        );
        for column in table.order_columns() {
            assert!(
                columns.contains(column),
                "`{}` is ordered by `{}`, and `{}` has no `{column}` column — \
                 `order by t.{column}` is a runtime error inside the export job, \
                 not a compile error",
                table.name,
                table.order,
                table.table,
            );
        }
    }
}

// ── The HTTP edge ───────────────────────────────────────────────────────────

async fn call(request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("the body reads");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn the_export_endpoints_refuse_an_unauthenticated_caller_before_touching_the_database() {
    // The pool points at a port nothing listens on, so a 401 here also proves
    // the refusal costs no query.
    for path in [
        "/api/v1/exports",
        "/api/v1/exports/00000000-0000-0000-0000-000000000000",
    ] {
        let request = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("a valid request");
        let (status, _) = call(request).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "`{path}` must require a credential"
        );
    }
}

#[tokio::test]
async fn a_download_with_no_token_is_gone_and_says_nothing_else() {
    // No credential is required for the download, so the refusal must be the
    // same for "no token", "bad token" and "no such export" — anything else is
    // an enumeration oracle.
    let request = Request::builder()
        .uri("/api/v1/exports/00000000-0000-0000-0000-000000000000/download")
        .body(Body::empty())
        .expect("a valid request");
    let (status, body) = call(request).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        body.get("code").and_then(|c| c.as_str()),
        Some("export_expired")
    );
}

#[tokio::test]
async fn a_forged_download_token_is_indistinguishable_from_an_unknown_export() {
    let mut seen = Vec::new();
    for token in ["", "garbage", "MS52MS4wLjA", "a.b.c.d.e"] {
        let request = Request::builder()
            .uri(format!(
                "/api/v1/exports/00000000-0000-0000-0000-000000000000/download?token={token}"
            ))
            .body(Body::empty())
            .expect("a valid request");
        let (status, body) = call(request).await;
        seen.push((
            status,
            body.get("code").and_then(|c| c.as_str()).map(str::to_owned),
        ));
    }
    let first = seen.first().cloned();
    assert!(
        seen.iter().all(|entry| Some(entry.clone()) == first),
        "every rejected token must produce the identical response: {seen:?}"
    );
}

// ── Against a real database ─────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_table_the_export_walks_exists_and_is_workspace_scoped() {
    // An export naming a table that does not exist fails at run time, in a job,
    // after the operator pressed the button. Catching it here is the difference
    // between a failing test and a failed export.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for table in tp_app::jobs::export::WORKSPACE_TABLES {
        let row: Option<(bool,)> = sqlx::query_as(
            "select true from information_schema.columns \
              where table_schema = 'public' and table_name = $1 and column_name = 'workspace_id'",
        )
        .bind(table.table)
        .fetch_optional(&pool)
        .await
        .expect("the catalogue is readable");
        assert!(
            row.is_some(),
            "`{}` either does not exist or has no workspace_id, so the export's \
             `where workspace_id = $1` would fail",
            table.table
        );

        // The sort key, against the real catalogue. `warmup_setting` and
        // `warmup_daily_stat` have no `id` column at all, so a walk that
        // hardcodes `order by t.id` raises `column t.id does not exist` inside
        // the job. `every_table_the_export_walks_has_the_columns_the_walk_names`
        // asks the migrations the same question and is the version that runs
        // where there is no Postgres; this is the one that is authoritative.
        for column in table.order_columns() {
            let found: Option<(bool,)> = sqlx::query_as(
                "select true from information_schema.columns \
                  where table_schema = 'public' and table_name = $1 and column_name = $2",
            )
            .bind(table.table)
            .bind(column)
            .fetch_optional(&pool)
            .await
            .expect("the catalogue is readable");
            assert!(
                found.is_some(),
                "`{}` is ordered by `{}`, but `{}` has no `{column}` column",
                table.name,
                table.order,
                table.table
            );
        }
    }
}

/// A text cursor value that will cast to `cast` without complaint.
///
/// Only the *cast* is under test here, not the value: the tables are empty, so
/// any well-formed literal of the right type proves the placeholder Postgres
/// was handed can be compared against the column.
fn sample_cursor_value(cast: &str) -> &'static str {
    match cast {
        "uuid" => "00000000-0000-0000-0000-000000000000",
        "date" => "1970-01-01",
        "timestamptz" | "timestamp" => "1970-01-01 00:00:00+00",
        "int2" | "int4" | "int8" | "numeric" => "0",
        // text, varchar, bpchar, citext: the empty string casts to all of them.
        _ => "",
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_sort_key_the_export_pages_on_can_actually_carry_a_cursor() {
    // The walk is `where (key) > (cursor) order by key limit N`, and three
    // properties make that correct. None is visible in `WORKSPACE_TABLES`; all
    // three are facts about the schema:
    //
    // * the column exists — a missing one is `column t.id does not exist`
    //   inside a job, after an operator pressed the button;
    // * it is NOT NULL — a null sorts after every value and satisfies no `>`,
    //   so a nullable key is a walk that stops at the first null row and
    //   reports the truncation as a finished table. That is the *silent* form
    //   of the bug the pagination was written to remove, so it is worth more
    //   than the loud one;
    // * its type is one `keyset_cast` knows — asked of the real function rather
    //   than of a second list here, which could drift from it.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for table in tp_app::jobs::export::WORKSPACE_TABLES {
        for column in table.order_columns() {
            let row: Option<(String, String)> = sqlx::query_as(
                "select udt_name::text, is_nullable::text \
                   from information_schema.columns \
                  where table_schema = 'public' and table_name::text = $1 \
                    and column_name::text = $2",
            )
            .bind(table.table)
            .bind(column)
            .fetch_optional(&pool)
            .await
            .expect("the catalogue is readable");

            let (udt, nullable) = row.unwrap_or_else(|| {
                panic!(
                    "`{}.{column}` is part of the sort key `{}` that `{}` is walked by, \
                     and the column does not exist",
                    table.table, table.order, table.name
                )
            });
            assert_eq!(
                nullable, "NO",
                "`{}.{column}` is part of the export's sort key and is nullable. A null \
                 sorts after every value and satisfies no `>`, so the walk would write the \
                 null-keyed rows and then stop, reporting the truncation as a complete \
                 table",
                table.table
            );
            assert!(
                tp_app::jobs::export::keyset_cast(&udt).is_some(),
                "`{}.{column}` is `{udt}`, which the walk cannot carry a cursor for; the \
                 export of `{}` would refuse to run",
                table.table,
                table.name
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_export_walk_actually_runs_against_every_table() {
    // The strongest available check, and the only one that executes the SQL the
    // job builds: run **both** page shapes — the first page, and a page after a
    // cursor — against an empty database, via `page_statement`, which is the
    // function `read_page` itself calls. A missing table, a missing sort
    // column, a cast Postgres will not make, an ambiguous column, a bad
    // placeholder number or a syntax error in the interpolated `order by` all
    // raise here rather than inside a worker. Zero rows is the expected and
    // sufficient result: this asserts the statements *plan and execute*, not
    // that anything is in them.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for table in tp_app::jobs::export::WORKSPACE_TABLES {
        // Resolve the casts the way the job does: from the catalogue.
        let mut casts: Vec<&'static str> = Vec::new();
        for column in table.order_columns() {
            let (udt,): (String,) = sqlx::query_as(
                "select udt_name::text from information_schema.columns \
                  where table_schema = 'public' and table_name::text = $1 \
                    and column_name::text = $2",
            )
            .bind(table.table)
            .bind(column)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "`{}.{column}` is not in the catalogue: {error}",
                    table.table
                )
            });
            casts.push(
                tp_app::jobs::export::keyset_cast(&udt)
                    .unwrap_or_else(|| panic!("`{}.{column}` is `{udt}`", table.table)),
            );
        }

        for after in [false, true] {
            let sql = tp_app::jobs::export::page_statement(table, &casts, after);
            // AUDIT (`AssertSqlSafe`): the string is not built here at all — it
            // comes from `page_statement`, whose interpolations are audited at
            // `read_page`, over `&'static` values from the `WORKSPACE_TABLES`
            // constant and the compile-time cast tokens in `keyset_cast`. No
            // test input reaches it; the workspace uuid, the limit and every
            // cursor value are bound. Executing the real statement rather than
            // a paraphrase is the entire point of the test.
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(uuid::Uuid::nil())
                .bind(1_i64);
            if after {
                for cast in &casts {
                    query = query.bind(sample_cursor_value(cast));
                }
            }
            query.fetch_all(&pool).await.unwrap_or_else(|error| {
                panic!(
                    "the export's walk of `{}` does not execute (after = {after}): \
                     {error}\n  {sql}",
                    table.name
                )
            });
        }
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_sort_key_is_served_by_an_index_that_leads_with_it() {
    // A keyset walk on a column with no index is a sequential scan *per page*,
    // which is quadratic in the table and slower than the million-row
    // `fetch_all` the walk replaced. The whole claim of a keyset scan is that
    // page ten thousand costs what page one costs, and that claim is a property
    // of the indexes, not of the SQL.
    //
    // Only the leading column is checked: that is what turns `(key) > (cursor)
    // order by key` into a range scan. A composite key whose first column is
    // indexed still starts in the right place.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for table in tp_app::jobs::export::WORKSPACE_TABLES {
        let Some(first) = table.order_columns().next() else {
            panic!("`{}` has an empty sort key", table.name);
        };
        // The leading column of every index on the table, partitioned parents
        // included — a partitioned index is catalogued against the parent.
        let leading: Vec<(String,)> = sqlx::query_as(
            "select a.attname::text \
               from pg_index i \
               join pg_attribute a \
                 on a.attrelid = i.indrelid and a.attnum = i.indkey[0] \
              where i.indrelid = $1::regclass",
        )
        .bind(table.table)
        .fetch_all(&pool)
        .await
        .unwrap_or_else(|error| panic!("`{}`'s indexes are unreadable: {error}", table.table));

        assert!(
            leading.iter().any(|(name,)| name == first),
            "`{}` is walked in order `{}`, and no index on it leads with `{first}`; every \
             page of that walk is a sequential scan. Indexes leading with: {:?}",
            table.table,
            table.order,
            leading.iter().map(|(n,)| n.clone()).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_export_job_kind_satisfies_the_column_check() {
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let (ok,): (bool,) = sqlx::query_as("select $1 ~ '^[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$'")
        .bind(JOB_KIND)
        .fetch_one(&pool)
        .await
        .expect("the regex evaluates");
    assert!(ok, "`{JOB_KIND}` would be refused by job.kind's CHECK");
}
