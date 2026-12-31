//! The CRM's HTTP surface, as the published document describes it.
//!
//! The defect this file exists to catch is the one this codebase keeps
//! producing: a complete, tested subsystem that nothing can reach. A 26 KB
//! `CrmService` and a 41 KB `deal` repository compile and pass their unit tests
//! whether or not a single route calls them. So these assertions are about the
//! *document* — the routes really registered, in the router really built — and
//! they go red the moment a `routes!` line is dropped.
//!
//! Two further properties are checked here rather than against a database,
//! because they are properties of the contract rather than of any row:
//!
//! 1. **The board reports no forecast.** `GET /crm/pipelines/{id}/board` sums
//!    the values operators typed. If a `weighted_value`, `forecast` or
//!    `expected_value` field ever appears in that schema, somebody has started
//!    multiplying a guess at a stage probability by a guess at a deal value and
//!    rendering the product to the cent. PRODUCT.md forbids exactly that.
//! 2. **A stage change is a human action.** `POST /crm/deals/{id}/move` takes
//!    no `source` field. A caller able to name its own source could route a
//!    reply classifier's guess past the refusal in `CrmService::move_to_stage`,
//!    and a pipeline that reports meetings nobody booked is worse than none.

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

/// Every CRM route, as OpenAPI names it: no `/api/v1` prefix, path templates
/// rather than ids, lowercase methods.
///
/// `design-api.md` §4.18 is the source. What is deliberately **not** here is
/// listed in `not_implemented`, below — an honest gap beats a handler that
/// lies.
const ROUTES: &[(&str, &str)] = &[
    ("get", "/crm/pipelines"),
    ("post", "/crm/pipelines"),
    ("patch", "/crm/pipelines/{id}"),
    ("delete", "/crm/pipelines/{id}"),
    ("get", "/crm/pipelines/{id}/board"),
    ("get", "/crm/deals"),
    ("post", "/crm/deals"),
    ("get", "/crm/deals/{id}"),
    ("patch", "/crm/deals/{id}"),
    ("delete", "/crm/deals/{id}"),
    ("post", "/crm/deals/{id}/move"),
    ("get", "/crm/deals/{id}/history"),
    ("post", "/crm/deals/bulk"),
    ("get", "/crm/attribution"),
];

/// The CRM routes design-api.md marks `Idem: req` — the ones that *refuse* a
/// request carrying no `Idempotency-Key`.
///
/// Both append to an audit trail nothing de-duplicates: a stage move writes a
/// `deal_stage_history` interval and emits `deal_stage_changed`, plus
/// `deal_won`/`deal_lost` on a terminal column.
///
/// `POST /crm/pipelines` and `POST /crm/deals` are deliberately **not** here.
/// They are `Idem: yes` — a key is honoured when offered and the request
/// proceeds without one — so asserting a `422` for them would pin down the
/// opposite of what they do.
const IDEMPOTENT: &[(&str, &str)] = &[
    ("post", "/crm/deals/{id}/move"),
    ("post", "/crm/deals/bulk"),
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
async fn every_crm_route_is_registered_and_reachable() {
    let document = openapi().await;
    for (method, path) in ROUTES {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is in design-api.md §4.18 but is not in the router; the service \
             behind it is unreachable, which is the exact defect this file exists to catch"
        );
        assert_eq!(
            operation["tags"][0].as_str(),
            Some("crm"),
            "`{method} {path}` is not tagged `crm`, so it will not appear in the CRM section of \
             the reference"
        );
    }
}

#[tokio::test]
async fn every_idempotent_crm_route_documents_the_refusal_a_missing_key_earns() {
    // A drift guard, and an honest one about what it proves: it checks the
    // annotation. `tests/idempotency_routes.rs` checks the behaviour against a
    // database. What this catches is the half-edit — a handler reverted to a
    // plain `Json<T>` while its `#[utoipa::path]` still promises a `422`.
    let document = openapi().await;
    for (method, path) in IDEMPOTENT {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is missing from the document entirely"
        );
        assert!(
            operation["responses"]["422"].is_object(),
            "`{method} {path}` requires an Idempotency-Key, so its document must say what happens \
             without one"
        );
    }
}

#[tokio::test]
async fn the_board_reports_what_was_counted_and_never_a_forecast() {
    let document = openapi().await;
    let board = &document["components"]["schemas"]["BoardView"];
    assert!(board.is_object(), "the board schema is published");

    // Field *names*, not the rendered schema: the descriptions say the word
    // "weighted" precisely to explain that nothing here is weighted.
    let fields = document["components"]["schemas"]["BoardColumnView"]["properties"]
        .as_object()
        .expect("the column schema has fields");
    for name in fields.keys() {
        for banned in ["weighted", "forecast", "expected_value", "projected"] {
            assert!(
                !name.contains(banned),
                "the board column carries `{name}`. Multiplying an operator's guess at a stage \
                 probability by their guess at a deal value produces a figure that looks measured \
                 and is not; PRODUCT.md forbids printing it."
            );
        }
    }

    let columns = &board["properties"]["columns"];
    assert!(columns.is_object(), "a board is its columns");
    assert!(
        board["properties"]["open_value_total"].is_object(),
        "the board header states a total, so the operator can see the sum they typed"
    );
}

#[tokio::test]
async fn moving_a_deal_offers_the_caller_no_way_to_name_its_own_source() {
    // The guardrail, expressed as an absence. `MoveSource::Human` is hard-coded
    // in the handler; the service refuses `Classification` and `Automation` for
    // any stage but the entry one. A `source` field on this request body would
    // hand a caller the key to that lock.
    let document = openapi().await;
    let schema = serde_json::to_string(&document["components"]["schemas"]["MoveDealRequest"])
        .expect("serialises");
    assert!(
        !schema.contains("\"source\""),
        "MoveDealRequest accepts a `source`. A reply classifier deciding a meeting happened is a \
         model asserting a fact about the world; stage changes past the entry column are a human \
         action and the API must not offer a way around that."
    );
    assert!(
        schema.contains("stage_id"),
        "a move names the stage it moves to"
    );
}

#[tokio::test]
async fn the_deal_object_carries_the_whole_attribution_chain() {
    // The one thing a general-purpose CRM cannot reconstruct after the fact,
    // and therefore the whole reason this pipeline exists rather than a
    // "connect your CRM" button.
    let document = openapi().await;
    let attribution = &document["components"]["schemas"]["AttributionBlock"]["properties"];
    for field in [
        "campaign_id",
        "step_index",
        "variant_id",
        "thread_id",
        "first_reply_message_id",
    ] {
        assert!(
            attribution[field].is_object(),
            "a deal without `{field}` is a row a spreadsheet could hold; the attribution chain is \
             what makes the handoff to a real CRM worth anything"
        );
    }
}

#[tokio::test]
async fn the_documented_scope_is_a_pipeline_and_says_so() {
    // PRODUCT.md's honesty rule, checked where a reader will actually meet it.
    // This is a pipeline for outbound conversations. It has no companies, no
    // products, no quotes and no custom objects, and the reference must not
    // grow schemas that imply otherwise while the docs claim restraint.
    let document = openapi().await;
    let schemas = document["components"]["schemas"]
        .as_object()
        .expect("the document has schemas");
    // `ForecastView` is deliberately absent from this list: capacity planning
    // publishes one, and it forecasts sending volume from a rate the operator
    // set, which is arithmetic rather than a guess about somebody's intent.
    for pretender in [
        "CompanyView",
        "QuoteView",
        "ProductView",
        "DealForecastView",
        "PipelineForecastView",
    ] {
        assert!(
            !schemas.contains_key(pretender),
            "`{pretender}` appeared. outhey's CRM is a pipeline for outbound conversations, not \
             a Salesforce competitor; the handoff to a real CRM is this API plus the `deal_*` \
             webhooks."
        );
    }
}

/// What design-api.md §4.18 describes and this repository does not implement.
///
/// Stated rather than stubbed. A handler that returns an empty list for
/// `GET /crm/tasks` would read as "no tasks" instead of "no such feature",
/// which is the more expensive of the two lies.
#[test]
fn not_implemented_is_recorded_rather_than_faked() {
    const GAPS: &[(&str, &str)] = &[
        (
            "/crm/tasks",
            "there is no `task` table, repository or service; manual-task sequence steps \
             (design-api.md §4.9 `type: manual_task`) have nothing to write to",
        ),
        (
            "/crm/salesflows",
            "no saved-view storage exists for deals or leads",
        ),
        (
            "/crm/reports/summary",
            "`GET /crm/attribution` covers the by-campaign half; the stage-duration and \
             conversion-rate halves need queries the repository does not have",
        ),
    ];
    assert_eq!(GAPS.len(), 3, "the gap list is maintained by hand; edit it");
    for (path, reason) in GAPS {
        assert!(
            !reason.is_empty(),
            "`{path}` is listed as a gap with no reason, which is not an honest gap"
        );
    }
}
