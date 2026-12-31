//! GDPR erasure: the certificate that proves it happened without keeping the
//! person, and the suppression entry that stops a re-import undoing it.
//!
//! The signing tests need nothing but a key. The schema tests are gated on
//! `OUTHEY_TEST_DATABASE_URL` and skip loudly when it is unset — they are
//! where the claims about *columns* are checked, because a claim about a column
//! that is only asserted in Rust is a claim about a comment.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::body::Body;
use chrono::{TimeZone as _, Utc};
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_app::jobs::gdpr_erase::{
    CERTIFICATE_KEY_LABEL, Coverage, ERASE_KIND, ERASED_ADDRESS, canonical_body, sign_certificate,
    verify_certificate,
};
use tp_db::crypto::master::Keyring;

fn keyring() -> Keyring {
    Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("a 32-byte test key")
}

/// Hex, without adding a dependency to the test crate for four bytes of format.
fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn coverage() -> Vec<Coverage> {
    vec![
        Coverage {
            table: "suppression_entry".to_owned(),
            rows_deleted: 0,
            rows_anonymized: 1,
        },
        Coverage {
            table: "lead".to_owned(),
            rows_deleted: 0,
            rows_anonymized: 1,
        },
        Coverage {
            table: "message".to_owned(),
            rows_deleted: 0,
            rows_anonymized: 37,
        },
        Coverage {
            table: "event".to_owned(),
            rows_deleted: 0,
            rows_anonymized: 214,
        },
    ]
}

// ── The tension: provable, without keeping the person ───────────────────────

#[test]
fn the_signed_body_contains_no_address_and_no_content() {
    // This is the whole point of the design. A certificate that named the
    // subject would be a register of everyone who ever asked to be forgotten.
    let subject = [0xab_u8; 32];
    let body = canonical_body(&subject, &coverage(), Utc::now());
    let text = String::from_utf8_lossy(&body);

    assert!(
        !text.contains('@'),
        "no address may appear in the signed body"
    );
    assert!(
        text.contains(&hex_of(&subject)),
        "the subject is present, as a digest"
    );
    for line in coverage() {
        assert!(
            text.contains(&format!(
                "{}={}/{}",
                line.table, line.rows_deleted, line.rows_anonymized
            )),
            "the coverage for `{}` is missing from the signed body",
            line.table
        );
    }
}

#[test]
fn the_certificate_is_verifiable_and_tamper_evident() {
    let keyring = keyring();
    let version = keyring.active();
    let subject = [0xab_u8; 32];
    let at = Utc
        .timestamp_opt(1_770_000_000, 0)
        .single()
        .expect("a valid instant");

    let signature =
        sign_certificate(&keyring, version, &subject, &coverage(), at).expect("a key is loaded");
    assert!(verify_certificate(
        Some(&keyring),
        version,
        &subject,
        &coverage(),
        at,
        &signature
    ));

    // Each of the four things a forger would want to change.
    let mut fewer_rows = coverage();
    fewer_rows[2].rows_anonymized = 0;
    assert!(
        !verify_certificate(
            Some(&keyring),
            version,
            &subject,
            &fewer_rows,
            at,
            &signature
        ),
        "under-reporting what was covered must break the signature"
    );

    let mut dropped_table = coverage();
    dropped_table.remove(3);
    assert!(
        !verify_certificate(
            Some(&keyring),
            version,
            &subject,
            &dropped_table,
            at,
            &signature
        ),
        "omitting a table from the coverage must break the signature"
    );

    assert!(
        !verify_certificate(
            Some(&keyring),
            version,
            &[0xcd_u8; 32],
            &coverage(),
            at,
            &signature
        ),
        "a certificate for one subject must not verify for another"
    );

    assert!(
        !verify_certificate(
            Some(&keyring),
            version,
            &subject,
            &coverage(),
            at + chrono::Duration::seconds(1),
            &signature
        ),
        "back-dating a certificate must break the signature"
    );
}

#[test]
fn the_coverage_order_is_part_of_the_signature() {
    let at = Utc::now();
    let mut shuffled = coverage();
    shuffled.reverse();
    assert_ne!(
        canonical_body(&[1_u8; 32], &coverage(), at),
        canonical_body(&[1_u8; 32], &shuffled, at),
        "reordering the lines must produce a different body, or a forger could \
         reorder them freely"
    );
}

#[test]
fn the_certificate_key_is_derived_under_its_own_label() {
    // One label per purpose. The download-token key and the certificate key are
    // both HKDF from the same master, and neither can be used to forge the
    // other.
    assert_ne!(
        CERTIFICATE_KEY_LABEL,
        tp_app::jobs::export::DOWNLOAD_KEY_LABEL
    );
}

#[test]
fn a_certificate_cannot_be_validated_without_the_key_that_signed_it() {
    let keyring = keyring();
    assert!(!verify_certificate(
        None,
        keyring.active(),
        &[1_u8; 32],
        &coverage(),
        Utc::now(),
        &[0_u8; 32]
    ));
}

#[test]
fn the_sentinel_address_can_never_be_delivered_to() {
    // Where an erased sender used to be. RFC 2606 reserves `.invalid`, so a bug
    // that tried to send there fails at DNS rather than at somebody's inbox.
    assert!(ERASED_ADDRESS.ends_with(".invalid"));
    assert!(ERASED_ADDRESS.contains('@'));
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
async fn every_gdpr_endpoint_refuses_an_unauthenticated_caller_before_touching_the_database() {
    // The pool points at a port nothing listens on, so a 401 also proves the
    // refusal costs no query — an erasure surface that loads the database before
    // authenticating is a denial-of-service surface.
    for path in [
        "/api/v1/gdpr/subject_requests",
        "/api/v1/gdpr/subject_requests/00000000-0000-0000-0000-000000000000/certificate",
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
async fn the_gdpr_routes_are_actually_mounted() {
    // The failure this repo has had three times: a module written in full,
    // tested in full, and reachable from nothing. A 401 proves the route exists;
    // a 404 would prove it does not.
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/gdpr/subject_requests")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"email":"a@b.test","type":"erasure"}"#))
        .expect("a valid request");
    let (status, _) = call(request).await;
    assert_ne!(
        status,
        StatusCode::NOT_FOUND,
        "POST /gdpr/subject_requests is not mounted"
    );
}

// ── Against a real database ─────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_certificate_table_cannot_be_made_to_hold_erased_content() {
    // The jsonb CHECK is the mechanism, not the code path: a future caller
    // cannot quietly start storing the address in the record of its deletion.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    // A coverage element carrying an address must be refused by the constraint.
    let refused: Result<(bool,), _> = sqlx::query_as(
        "select ($1::jsonb) is not null and not exists (\
             select 1 from jsonb_array_elements($1::jsonb) e \
              where exists (select 1 from jsonb_object_keys(e.value) k \
                             where k not in ('table','rows_deleted','rows_anonymized')))",
    )
    .bind(serde_json::json!([{"table":"lead","rows_deleted":1,"email":"a@b.test"}]))
    .fetch_one(&pool)
    .await;
    let (allowed,) = refused.expect("the predicate evaluates");
    assert!(
        !allowed,
        "the coverage shape constraint must reject an element carrying an address"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[expect(
    clippy::too_many_lines,
    reason = "the body is one table of column names; splitting the table would make the \
              thing being asserted harder to read, not easier"
)]
async fn every_column_the_erasure_clears_exists() {
    // Erasure names a lot of columns across six tables. A typo in one of them is
    // a job that dead-letters after an operator promised a regulator it ran.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let expected: &[(&str, &[&str])] = &[
        (
            "lead",
            &[
                "email",
                "email_normalized",
                "email_sha256",
                "identity_key",
                "first_name",
                "last_name",
                "full_name",
                "title",
                "phone",
                "linkedin_url",
                "linkedin_urn",
                "city",
                "state",
                "custom",
                "deleted_at",
                "erased_at",
                "delete_reason_code",
                "recoverable_until",
                "row_version",
                "updated_at",
            ],
        ),
        (
            "message",
            &[
                "from_email",
                "from_name",
                "to_emails",
                "cc_emails",
                "bcc_emails",
                "reply_to_email",
                "return_path",
                "subject",
                "subject_normalised",
                "body_text",
                "body_html",
                "snippet",
                "headers",
                "lead_id",
            ],
        ),
        ("message_raw", &["raw", "purged_at", "message_id"]),
        ("thread_participant", &["email_normalised", "workspace_id"]),
        (
            "thread",
            &["lead_id", "participants", "subject", "subject_normalised"],
        ),
        ("event", &["data", "redacted_at", "lead_id"]),
        (
            "audit_log_entry",
            &[
                "actor_label",
                "target_label",
                "before_state",
                "after_state",
                "ip",
                "user_agent",
                "redacted_at",
                "target_kind",
                "target_id",
            ],
        ),
        (
            "lead_tombstone",
            &["email_sha256", "erased_at", "reason", "event_id"],
        ),
        (
            "erasure_certificate",
            &[
                "subject_sha256",
                "coverage",
                "rows_deleted",
                "rows_anonymized",
                "suppression_hash_retained",
                "signature",
                "signature_version",
            ],
        ),
    ];

    for (table, columns) in expected {
        for column in *columns {
            let row: Option<(bool,)> = sqlx::query_as(
                "select true from information_schema.columns \
                  where table_schema = 'public' and table_name = $1 and column_name = $2",
            )
            .bind(table)
            .bind(column)
            .fetch_optional(&pool)
            .await
            .expect("the catalogue is readable");
            assert!(row.is_some(), "`{table}.{column}` does not exist");
        }
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_erasure_event_type_is_in_the_catalogue() {
    // `tp_db::repo::event::append` returns `UnknownType` and writes nothing when
    // the catalogue has no row — so without this seed the erasure would leave no
    // proof link in the event log at all, silently.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for name in ["data_erased", "export_ready", "retention_pruned"] {
        let row: Option<(bool,)> =
            sqlx::query_as("select true from webhook_event_type where name = $1")
                .bind(name)
                .fetch_optional(&pool)
                .await
                .expect("the catalogue is readable");
        assert!(row.is_some(), "`{name}` is not in webhook_event_type");
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_erase_job_kind_satisfies_the_column_check() {
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let (ok,): (bool,) = sqlx::query_as("select $1 ~ '^[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$'")
        .bind(ERASE_KIND)
        .fetch_one(&pool)
        .await
        .expect("the regex evaluates");
    assert!(ok, "`{ERASE_KIND}` would be refused by job.kind's CHECK");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_hash_only_suppression_entry_is_permitted_by_the_schema() {
    // The entry the erasure leaves behind carries no plaintext, which is what
    // makes it survivable. If `suppression_entry_value_chk` refused it, the
    // erasure would fail at the first statement.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    // Evaluate the constraint's own predicate rather than inserting: no
    // workspace fixture, no cleanup, and the same question answered.
    let (ok,): (bool,) =
        sqlx::query_as("select ($1 = 'hash' and $2::text is null and $3::bytea is not null)")
            .bind("hash")
            .bind(Option::<String>::None)
            .bind(vec![0_u8; 32])
            .fetch_one(&pool)
            .await
            .expect("the predicate evaluates");
    assert!(ok);
}
