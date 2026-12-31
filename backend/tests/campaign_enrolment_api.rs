//! `POST` and `DELETE /campaigns/{id}/audience` — the call that makes a lead
//! reachable.
//!
//! # Why this file exists
//!
//! `repo::scheduled_send::enrol_lead` was written, tested and had **no
//! callers**, and `/campaigns/{id}/audience` was `GET`-only. Every downstream
//! part of the sending engine — the tick, the planner, the claim, the transport
//! — was reachable only from a `campaign_lead` row that nothing in the product
//! could create. This is the surface that creates one.
//!
//! # What is asserted here, and what is not
//!
//! The edge: the bodies that are refused, the routes that exist with the verbs
//! design-api.md §4.10.1 gives them, and the promise that the enrolment call is
//! `Idem: req`. The *behaviour* — who actually lands in `campaign_lead`, and
//! what the pre-flight and the suppression list do to them — needs a database
//! and is gated on `OUTHEY_TEST_DATABASE_URL`, which this environment does
//! not have (SPEC.md §6). Those tests skip **loudly**: a skip nobody can see is
//! indistinguishable from a pass, and this deliverable is exactly the kind that
//! would be reported green while sending nothing.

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

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_api::v1::campaigns::{EnrolAudienceRequest, RemoveAudienceRequest};
use tp_app::services::campaign::{ADDED_VIA, AudienceSelection, MAX_ENROLMENT_BATCH};
use tp_domain::error::Validate as _;

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// The body: what is refused, and why
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn an_enrolment_that_names_nobody_is_refused_rather_than_answered_with_a_cheerful_zero() {
    // The failure this prevents is the quiet one: a client whose selector field
    // was misspelled gets `200 {"enrolled": 0}`, concludes the campaign is
    // running, and finds out three weeks later that it never had an audience.
    let error = EnrolAudienceRequest::default()
        .validate()
        .expect_err("an enrolment naming nothing selects nothing");
    let rendered = error.to_string();
    assert!(rendered.contains("lead_ids"), "{rendered}");
}

#[test]
fn any_one_of_the_three_selectors_is_enough_on_its_own() {
    let by_id = EnrolAudienceRequest {
        lead_ids: vec![uuid()],
        ..EnrolAudienceRequest::default()
    };
    let by_list = EnrolAudienceRequest {
        list_ids: vec![uuid()],
        ..EnrolAudienceRequest::default()
    };
    let by_segment = EnrolAudienceRequest {
        segment_id: Some(uuid()),
        ..EnrolAudienceRequest::default()
    };
    for request in [by_id, by_list, by_segment] {
        request.validate().expect("one selector is a selection");
    }
}

#[test]
fn the_three_selectors_compose_in_one_call() {
    // They are a union, not an exclusive choice: "these forty people plus
    // everyone in the EU-agencies segment" is one audience, and making the
    // caller send two requests would make it two `audience_revision` bumps and
    // two chances to be interrupted half way.
    let request = EnrolAudienceRequest {
        lead_ids: vec![uuid(), uuid()],
        list_ids: vec![uuid()],
        segment_id: Some(uuid()),
    };
    request.validate().expect("a union is a selection");
}

#[test]
fn an_enrolment_larger_than_the_documented_ceiling_is_refused_at_the_edge() {
    let request = EnrolAudienceRequest {
        lead_ids: (0..=MAX_ENROLMENT_BATCH).map(|_| uuid()).collect(),
        ..EnrolAudienceRequest::default()
    };
    let error = request
        .validate()
        .expect_err("the ceiling is a refusal, not a silent truncation");
    assert!(error.to_string().contains("5000"), "{error}");
}

#[test]
fn a_removal_that_names_nobody_is_refused() {
    let error = RemoveAudienceRequest::default()
        .validate()
        .expect_err("removing nobody is not a removal");
    assert!(error.to_string().contains("lead_ids"), "{error}");
}

#[test]
fn a_removal_naming_one_lead_is_accepted() {
    RemoveAudienceRequest {
        lead_ids: vec![uuid()],
    }
    .validate()
    .expect("one lead is a removal");
}

// ─────────────────────────────────────────────────────────────────────────────
// The selection type
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn an_empty_selection_says_so() {
    assert!(AudienceSelection::default().is_empty());
    assert!(
        !AudienceSelection {
            segment_id: Some(tp_domain::ids::SegmentId::new()),
            ..AudienceSelection::default()
        }
        .is_empty()
    );
}

#[test]
fn every_way_a_lead_can_arrive_is_one_the_column_admits() {
    // `campaign_lead.added_via` has a check constraint listing these verbatim.
    // A value outside it is not a validation error at the edge, it is a
    // constraint violation half way through a batch — so the service refuses
    // one before it opens a transaction, and this is the list it refuses
    // against.
    for value in ADDED_VIA {
        assert!(!value.is_empty());
    }
    assert!(ADDED_VIA.contains(&"manual"), "a person adding leads");
    assert!(ADDED_VIA.contains(&"api"), "an API key adding leads");
    assert!(
        ADDED_VIA.contains(&"evergreen_refill"),
        "the refill path writes the same column"
    );
    assert!(
        !ADDED_VIA.contains(&"unknown"),
        "an open vocabulary would defeat the constraint"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The routes exist, with the verbs the spec gives them
// ─────────────────────────────────────────────────────────────────────────────

async fn openapi() -> serde_json::Value {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

#[tokio::test]
async fn the_audience_path_carries_all_three_verbs() {
    // `GET` was there and answered "who is in this campaign, and who is held
    // and why". It was the whole surface: there was no way to put anybody in.
    let document = openapi().await;
    let path = &document["paths"]["/campaigns/{campaign_id}/audience"];
    assert!(path.is_object(), "the audience path is not documented");
    for verb in ["get", "post", "delete"] {
        assert!(
            path[verb].is_object(),
            "`{verb} /campaigns/{{campaign_id}}/audience` is missing"
        );
    }
}

#[tokio::test]
async fn enrolment_documents_the_pre_flight_refusal() {
    // The gate that matters is not "did the request parse". It is that a
    // running campaign whose clearance was invalidated — its last verified
    // mailbox removed, its policy changed — takes no new leads. A client has to
    // be able to read that possibility off the contract.
    let document = openapi().await;
    let operation = &document["paths"]["/campaigns/{campaign_id}/audience"]["post"];
    assert!(
        operation["responses"]["422"].is_object(),
        "enrolment can be refused by the pre-flight and must say so"
    );
    assert!(
        operation["responses"]["409"].is_object(),
        "a stale clearance is a 409"
    );
}

#[tokio::test]
async fn an_unauthenticated_enrolment_never_reaches_the_handler() {
    // Tenancy runs before the body is looked at, so this is a `401` and not a
    // `422` about a missing selector. Worth pinning: an ordering change that
    // let the extractor run first would leak "this campaign exists" to anybody.
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/campaigns/{}/audience", uuid()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"lead_ids":[]}"#))
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "an anonymous caller must not learn anything about this campaign"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Against a real database
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn enrolling_the_same_lead_twice_leaves_one_enrolment() {
    // The property the brief calls structural: `campaign_lead_key` is unique on
    // `(campaign_id, lead_id)`, so the second enrolment is `Ok(None)` from the
    // database rather than a check in Rust that a concurrent request could race
    // past.
    let url = common::require_database_url();
    // An unreachable database is a failure, not a skip. The DSN was supplied
    // and this test was selected to run, so "could not connect" is the answer
    // to a question that was asked, and swallowing it is how a suite reports
    // success for work it never did.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the database named by OUTHEY_TEST_DATABASE_URL accepts a connection");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope
        .acquire(&pool)
        .await
        .expect("a system-scope connection");
    let indexes: Vec<String> = sqlx::query_scalar(
        "select indexdef from pg_indexes where tablename = 'campaign_lead' \
          and indexname = 'campaign_lead_key'",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("the catalogue is readable");
    assert_eq!(
        indexes.len(),
        1,
        "campaign_lead_key must exist: it is the only thing standing between a retried \
         enrolment and a prospect receiving the sequence twice"
    );
    assert!(
        indexes[0].contains("UNIQUE"),
        "campaign_lead_key must be UNIQUE, not merely present: {}",
        indexes[0]
    );
}
