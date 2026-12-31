//! The planner's HTTP surface, as the published document describes it.
//!
//! The defect this file exists to catch is the one this codebase keeps
//! producing: a complete, tested subsystem that nothing can reach. The planner's
//! arithmetic and its service both pass their own tests whether or not a single
//! route calls them. So these assertions are about the *document* — the routes
//! really registered, in the router really built — and they go red the moment a
//! `routes!` line or the `capacity::routes()` merge is dropped.
//!
//! Three contract properties are checked here rather than against a database,
//! because they are properties of the contract rather than of any row:
//!
//! 1. **Every response carries its provenance.** `inputs[]` and `honesty` are
//!    required members of both plan responses. A client cannot render a planner
//!    number without also holding the sentence that says whether it was read
//!    from a row, chosen by the operator, or assumed by us.
//! 2. **The planner is a read.** All three routes are `GET`, so none takes an
//!    idempotency key and none can be replayed into a mutation.
//! 3. **No field name states a benchmark.** If a `deliverability_score`,
//!    `expected_open_rate` or `inbox_placement` field ever appears in these
//!    schemas, somebody has started publishing a number this project has not
//!    measured. `PRODUCT.md` forbids exactly that.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::Request;
use tower::ServiceExt as _;

/// Every planner route, as OpenAPI names it: no `/api/v1` prefix, lowercase
/// methods.
const ROUTES: &[(&str, &str)] = &[
    ("get", "/capacity/policy"),
    ("get", "/capacity/plan"),
    ("get", "/capacity/estate"),
];

/// Query parameters the planner accepts, and which every client needs in order
/// to treat the shipped numbers as configuration rather than as fact.
const PARAMETERS: &[&str] = &[
    "target_daily_sends",
    "add_mailboxes",
    "per_mailbox_daily_ceiling",
    "mailboxes_per_domain",
    "ramp_start",
    "ramp_step",
    "per_domain_daily_ceiling",
    "sending_days",
    "horizon_days",
    "new_mailbox_lead_time_days",
    "max_mailboxes",
    "seat_minor_per_month",
    "domain_minor_per_year",
];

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
async fn every_planner_route_is_registered_and_reachable() {
    let document = openapi().await;
    for (method, path) in ROUTES {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "{method} {path} is not in the published document, so nothing can reach the planner"
        );
        assert_eq!(
            operation["tags"][0].as_str(),
            Some("capacity"),
            "{method} {path} is filed under the wrong tag"
        );
    }
}

#[tokio::test]
async fn the_planner_is_a_read_and_never_takes_a_mutation_verb() {
    let document = openapi().await;
    for (_, path) in ROUTES {
        let item = &document["paths"][path];
        for verb in ["post", "put", "patch", "delete"] {
            assert!(
                item[verb].is_null(),
                "{path} exposes {verb}: the planner writes nothing and must stay a read"
            );
        }
    }
}

#[tokio::test]
async fn every_planner_input_is_an_editable_query_parameter() {
    let document = openapi().await;
    let names: Vec<String> = document["paths"]["/capacity/plan"]["get"]["parameters"]
        .as_array()
        .expect("the plan route declares parameters")
        .iter()
        .filter_map(|parameter| parameter["name"].as_str().map(str::to_owned))
        .collect();
    for parameter in PARAMETERS {
        assert!(
            names.iter().any(|name| name == parameter),
            "{parameter} is not settable, so a shipped default would be unchangeable; got {names:?}"
        );
    }
}

#[tokio::test]
async fn both_plan_responses_carry_their_provenance() {
    let document = openapi().await;
    let schema = &document["components"]["schemas"]["PlanResponse"];
    assert!(schema.is_object(), "PlanResponse is not published");
    let required: Vec<&str> = schema["required"]
        .as_array()
        .expect("PlanResponse names required members")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    for member in ["inputs", "honesty", "warnings", "estate", "curve", "cost"] {
        assert!(
            required.contains(&member),
            "PlanResponse.{member} is optional; a client could render the numbers without it"
        );
    }

    let input = &document["components"]["schemas"]["PolicyInputView"];
    let input_required: Vec<&str> = input["required"]
        .as_array()
        .expect("PolicyInputView names required members")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    for member in ["key", "value", "source", "note"] {
        assert!(
            input_required.contains(&member),
            "PolicyInputView.{member} is optional; provenance that can be omitted is not provenance"
        );
    }
}

#[tokio::test]
async fn no_planner_schema_publishes_a_benchmark_field() {
    let document = openapi().await;
    let forbidden = [
        "deliverability_score",
        "deliverability_rate",
        "inbox_placement",
        "inbox_rate",
        "expected_open_rate",
        "open_rate",
        "reply_rate",
        "health_score",
        "reputation_score",
        "success_rate",
    ];
    for name in [
        "PlanResponse",
        "PolicyResponse",
        "EstateView",
        "RequirementView",
        "CurveView",
        "CurvePointView",
        "WhatIfView",
        "PlacementView",
        "CostView",
        "WarningView",
        "HonestyView",
        "PolicyInputView",
    ] {
        let schema = &document["components"]["schemas"][name];
        assert!(schema.is_object(), "{name} is not published");
        let Some(properties) = schema["properties"].as_object() else {
            continue;
        };
        for property in properties.keys() {
            assert!(
                !forbidden.contains(&property.as_str()),
                "{name}.{property} publishes a figure this project has not measured"
            );
        }
    }
}

/// The planner refuses an unauthenticated caller, like every workspace read.
#[tokio::test]
async fn the_planner_is_not_reachable_without_a_credential() {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/capacity/estate")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    assert!(
        response.status().is_client_error(),
        "an anonymous caller read the capacity planner: {}",
        response.status()
    );
}
