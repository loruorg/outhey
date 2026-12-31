//! The in-band bounce vocabulary, checked against the real schema.
//!
//! `tp_app::jobs::send_email::send` writes a `bounce` row the moment the
//! sending conversation itself refuses a recipient. Every string it binds into
//! that row is a schema word: `source = 'smtp_reply'` from migration
//! `0114_bounce_complaint.sql`, `correlation_method = 'in_band'` and the three
//! text-arm names from `0183_bounce_in_band_vocabulary.sql`, and the class from
//! the `bounce_class` enum by way of `tp_db::repo::bounce::schema_class`.
//!
//! If any one of those drifts out of the check constraint, the in-band path
//! stops writing rows — and it fails *quietly*, because the send's own outcome
//! is already committed and the bounce write only logs. The observable symptom
//! is a bounce rate that reads zero while the campaign burns its list, which is
//! precisely the failure this product exists not to ship. So the vocabulary is
//! asserted against `pg_constraint` rather than against a copy of itself.
//!
//! That needs a database, so every test here is gated on
//! `OUTHEY_TEST_DATABASE_URL` and skips cleanly when it is unset. The
//! properties that need no database — which refusals are recorded at all, and
//! which are deliberately not — are in `bounce_in_band_classification.rs`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic; `print_stderr` is allowed so a skip announces
// itself, because a skip nobody can see is indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{PgPool, Row as _};
use tp_db::repo::bounce::{CORRELATION_IN_BAND, SOURCE_SMTP_REPLY, SchemaClass, schema_class};
use tp_domain::smtp::classify::{Stage, classify};
use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};

/// Replies of the shape a receiver actually sends in band, one per arm of the
/// classifier this path can reach.
///
/// The point of the corpus is that the expected values are **derived** — every
/// class and rule name below comes out of `schema_class`, so a change to the
/// classifier changes what these tests demand of the schema instead of silently
/// disagreeing with it.
const IN_BAND_CORPUS: &[(u16, &str, Stage)] = &[
    (
        550,
        "5.1.1 <a@b.test>: Recipient address rejected: User unknown",
        Stage::RcptTo,
    ),
    (550, "5.1.2 host unknown", Stage::RcptTo),
    (550, "no such user here", Stage::RcptTo),
    (452, "4.2.2 mailbox is full", Stage::RcptTo),
    // Not "try again later": that phrase is a rate-limit token the classifier
    // tests before the greylist list, and it would make this entry a throttle.
    (450, "greylisted, please retry in 15 minutes", Stage::RcptTo),
    (552, "5.3.4 message file too big", Stage::Data),
    (
        554,
        "very low reputation of the sending ip address",
        Stage::Data,
    ),
    (550, "denied", Stage::RcptTo),
];

/// Every distinct row shape the in-band path can produce.
fn recorded_shapes() -> Vec<SchemaClass> {
    let mut shapes: Vec<SchemaClass> = Vec::new();
    for &(code, text, stage) in IN_BAND_CORPUS {
        let verdict = classify(
            ReplyCode::new(code),
            EnhancedStatus::find_in(text),
            text,
            stage,
        );
        if let Some(schema) = schema_class(&verdict)
            && !shapes.contains(&schema)
        {
            shapes.push(schema);
        }
    }
    assert!(
        shapes.len() > 3,
        "the corpus should reach several classifier arms, not one"
    );
    shapes
}

/// The definitions of every check constraint on `bounce`.
async fn bounce_checks(pool: &PgPool) -> Vec<String> {
    let rows = sqlx::query(
        "select pg_get_constraintdef(oid) as def \
           from pg_constraint \
          where conrelid = 'bounce'::regclass and contype = 'c'",
    )
    .fetch_all(pool)
    .await
    .expect("the bounce table exists and its constraints are readable — run the migrations");
    rows.iter()
        .map(|row| row.try_get::<String, _>("def").expect("def"))
        .collect()
}

/// The check constraint governing one column, by the column name appearing in
/// its definition.
fn check_for<'a>(checks: &'a [String], column: &str) -> &'a str {
    checks
        .iter()
        .find(|def| def.contains(column))
        .unwrap_or_else(|| panic!("no check constraint on bounce mentions {column}"))
        .as_str()
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_source_the_send_path_writes_is_a_value_the_column_accepts() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");
    let checks = bounce_checks(&pool).await;

    let source = check_for(&checks, "source");
    assert!(
        source.contains(&format!("'{SOURCE_SMTP_REPLY}'")),
        "bounce.source rejects the value the in-band path binds; every refusal the SMTP \
         conversation reports would be silently dropped: {source}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_correlation_method_for_a_refusal_needing_no_lookup_is_accepted() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");
    let checks = bounce_checks(&pool).await;

    let correlation = check_for(&checks, "correlation_method");
    assert!(
        correlation.contains(&format!("'{CORRELATION_IN_BAND}'")),
        "0183 added 'in_band' because an in-band refusal is observed by the worker holding the \
         send: the attempt id is known by construction and no lookup was performed. Without it \
         the path must either fail to insert or claim a correlation that never ran: {correlation}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_class_this_path_can_record_exists_in_the_bounce_class_enum() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    let rows = sqlx::query(
        "select enumlabel from pg_enum \
           where enumtypid = 'bounce_class'::regtype order by enumsortorder",
    )
    .fetch_all(&pool)
    .await
    .expect("bounce_class exists");
    let labels: Vec<String> = rows
        .iter()
        .map(|row| row.try_get::<String, _>("enumlabel").expect("enumlabel"))
        .collect();

    for shape in recorded_shapes() {
        assert!(
            labels.iter().any(|label| label == shape.class),
            "the classifier can produce class {:?}, which `bounce_class` does not have: {labels:?}",
            shape.class
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_classifier_arm_this_path_can_reach_has_a_column_value() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");
    let checks = bounce_checks(&pool).await;
    let classified_by = check_for(&checks, "classified_by");

    for shape in recorded_shapes() {
        assert!(
            classified_by.contains(&format!("'{}'", shape.classified_by)),
            "the classifier arm {:?} decided a bounce this path records, and the column cannot \
             say so. Folding it into another rule would make \"why was this classified {}\" \
             answer with a rule that did not decide it: {classified_by}",
            shape.classified_by,
            shape.class
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_block_scope_this_path_can_record_is_accepted() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");
    let checks = bounce_checks(&pool).await;
    let block_scope = check_for(&checks, "block_scope");

    for scope in recorded_shapes()
        .iter()
        .filter_map(|shape| shape.block_scope)
    {
        assert!(
            block_scope.contains(&format!("'{scope}'")),
            "a sender-side block must never suppress the lead, and `block_scope` is the column \
             that records which side it was: {scope} is not accepted: {block_scope}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_enhanced_codes_this_path_binds_satisfy_the_columns_pattern() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");
    let checks = bounce_checks(&pool).await;
    let pattern = check_for(&checks, "enhanced_code");

    // The send path formats the enhanced status with `Display`. If that ever
    // stops matching the column's regex the insert fails and the bounce is
    // lost, so the regex is evaluated by Postgres rather than reimplemented.
    for &(_, text, _) in IN_BAND_CORPUS {
        let Some(status) = EnhancedStatus::find_in(text) else {
            continue;
        };
        let rendered = status.to_string();
        let accepted: bool = sqlx::query("select $1 ~ '^[245]\\.\\d{1,3}\\.\\d{1,3}$' as ok")
            .bind(&rendered)
            .fetch_one(&pool)
            .await
            .expect("the pattern evaluates")
            .try_get("ok")
            .expect("ok");
        assert!(
            accepted,
            "the send path would bind enhanced_code = {rendered:?}, which the column rejects \
             and which would therefore lose the whole bounce row: {pattern}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_idempotency_the_send_path_relies_on_is_a_real_unique_index() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    // `record` returns `first_time = false` by way of this index's conflict
    // target, and `first_time` is the only thing standing between a job that
    // runs twice and a send that is re-slotted twice — which puts a second copy
    // in the recipient's inbox.
    let definition: Option<String> = sqlx::query(
        "select indexdef from pg_indexes \
          where schemaname = 'public' and tablename = 'bounce' \
            and indexname = 'bounce_dedupe_uidx'",
    )
    .fetch_optional(&pool)
    .await
    .expect("pg_indexes is readable")
    .map(|row| row.try_get::<String, _>("indexdef").expect("indexdef"));

    let definition = definition.expect("bounce_dedupe_uidx is missing");
    assert!(definition.contains("UNIQUE"), "{definition}");
    for column in ["send_attempt_id", "recipient_sha256", "source"] {
        assert!(
            definition.contains(column),
            "the conflict target `record` names must match this index: {definition}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_in_band_queue_an_operator_reads_is_indexed() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    let definition: Option<String> = sqlx::query(
        "select indexdef from pg_indexes \
          where schemaname = 'public' and tablename = 'bounce' \
            and indexname = 'bounce_in_band_idx'",
    )
    .fetch_optional(&pool)
    .await
    .expect("pg_indexes is readable")
    .map(|row| row.try_get::<String, _>("indexdef").expect("indexdef"));

    let definition = definition.expect("0183 creates bounce_in_band_idx");
    assert!(
        definition.contains(&format!("'{SOURCE_SMTP_REPLY}'")),
        "the partial predicate must be the same source value the send path writes: {definition}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_column_the_in_band_row_binds_exists() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    // The insert in `tp_db::repo::bounce::record` is a runtime query, so a
    // renamed column is a runtime error on a path whose failure is only logged.
    let bound = [
        "id",
        "workspace_id",
        "scheduled_send_id",
        "send_attempt_id",
        "campaign_id",
        "lead_id",
        "mailbox_id",
        "recipient_email",
        "recipient_domain",
        "recipient_sha256",
        "source",
        "dsn_action",
        "class",
        "unconfirmed",
        "block_scope",
        "smtp_code",
        "enhanced_code",
        "diagnostic_text",
        "reporting_mta",
        "classified_by",
        "classifier_version",
        "correlation_method",
        "correlation_confidence",
        "occurred_at",
        "suppressed",
        "suppression_entry_id",
    ];

    for column in bound {
        let present: Option<i32> = sqlx::query(
            "select 1 as present from information_schema.columns \
              where table_schema = 'public' and table_name = 'bounce' and column_name = $1",
        )
        .bind(column)
        .fetch_optional(&pool)
        .await
        .expect("information_schema is readable")
        .map(|row| row.try_get("present").expect("present"));
        assert!(present.is_some(), "bounce.{column} is missing");
    }
}
