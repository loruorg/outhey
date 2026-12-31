//! The warmup evidence surface, as the published document describes it.
//!
//! The defect this file exists to catch is this codebase's signature one: a
//! complete, tested subsystem that nothing can reach. Warmup was the largest
//! surviving instance — a 67 KB service, a 47 KB repository, twenty-two tables
//! including a partitioned `warmup_message`, a send job, a pairing tick, a
//! shipped `/app/warmup` screen — and a 507-byte route stub, so the screen
//! asked for `/api/v1/warmup` and got a 404.
//!
//! So these assertions are about the *router that is really built*, not about
//! the service's arithmetic. They go red the moment a `routes!` line or the
//! `warmup_messages::routes()` merge is dropped.
//!
//! Two further properties are checked here because they are properties of the
//! contract rather than of any row:
//!
//! 1. **The evidence surface is read-only.** Every route is `GET`, so none
//!    takes an idempotency key and none can be replayed into a mutation.
//! 2. **No field name states a benchmark.** If a `deliverability_score`,
//!    `inbox_rate`, `sender_score` or `expected_open_rate` ever appears in
//!    these schemas, somebody has started publishing a number this project has
//!    not measured. `PRODUCT.md` forbids exactly that, and warmup is where the
//!    temptation is strongest.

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

/// The evidence routes, as OpenAPI names them: no `/api/v1` prefix, `{id}`
/// braces, lowercase methods.
///
/// The first two are `design-api.md` §4.9 rows. `/warmup/pairings` is the
/// evidence behind them: it is what answers "why did this mailbox send only six
/// messages today", and without it `volume_capped_by` is an unsupported claim.
///
/// `GET /warmup/filter_recipes` is deliberately **not** in this list. It is a
/// §4.9 row, and it is registered by `v1/warmup.rs`, which owns the filter tag
/// the recipes quote. It is asserted below all the same — what matters is that
/// the route exists exactly once, not which module holds it.
const ROUTES: &[(&str, &str)] = &[
    ("get", "/mailboxes/{id}/warmup/messages"),
    ("get", "/mailboxes/{id}/warmup/analytics"),
    ("get", "/mailboxes/{id}/warmup/pairings"),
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

fn operation<'a>(doc: &'a serde_json::Value, method: &str, path: &str) -> &'a serde_json::Value {
    doc["paths"][path]
        .get(method)
        .unwrap_or_else(|| panic!("{method} {path} is not in the document"))
}

fn parameter_names(operation: &serde_json::Value) -> Vec<String> {
    operation["parameters"]
        .as_array()
        .map(|params| {
            params
                .iter()
                .filter_map(|param| param["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn every_warmup_evidence_route_is_registered() {
    let doc = openapi().await;
    for (method, path) in ROUTES {
        let paths = doc["paths"].get(path).unwrap_or_else(|| {
            panic!(
                "{path} is missing from the router — this is the exact \
                                       defect that shipped a /app/warmup screen calling a 404"
            )
        });
        assert!(
            paths.get(method).is_some(),
            "{method} {path} is missing from the router"
        );
    }
}

#[tokio::test]
async fn the_evidence_surface_is_read_only() {
    let doc = openapi().await;
    for (method, path) in ROUTES {
        assert_eq!(*method, "get", "{path} must be a read");
        let operation = operation(&doc, method, path);
        assert!(
            !parameter_names(operation)
                .iter()
                .any(|name| name.eq_ignore_ascii_case("idempotency-key")),
            "{path} is a read; an idempotency key on it would imply a replayable mutation"
        );
    }
}

#[tokio::test]
async fn the_message_log_paginates_by_keyset_and_bounds_its_window() {
    let doc = openapi().await;
    let names = parameter_names(operation(&doc, "get", "/mailboxes/{id}/warmup/messages"));

    for required in ["limit", "cursor", "placement"] {
        assert!(
            names.iter().any(|name| name == required),
            "`{required}` is a design-api.md §4.9 parameter for the message log; got {names:?}"
        );
    }
    // `warmup_message` is RANGE-partitioned monthly on `sent_at`. An unbounded
    // log read touches all thirteen retained partitions, so the window is a
    // first-class parameter rather than an implementation detail.
    assert!(
        names.iter().any(|name| name == "days"),
        "the message log must expose its window: the table is partitioned on sent_at"
    );
    assert!(
        !names.iter().any(|name| name == "offset" || name == "page"),
        "OFFSET paging on a partitioned high-volume table re-scans every skipped row"
    );
}

#[tokio::test]
async fn the_pairing_log_paginates_by_keyset() {
    let doc = openapi().await;
    let names = parameter_names(operation(&doc, "get", "/mailboxes/{id}/warmup/pairings"));
    for required in ["limit", "cursor", "days"] {
        assert!(
            names.iter().any(|name| name == required),
            "`{required}` is missing from the pairing log; got {names:?}"
        );
    }
    assert!(!names.iter().any(|name| name == "offset"));
}

#[tokio::test]
async fn the_analytics_route_takes_the_documented_query() {
    let doc = openapi().await;
    let names = parameter_names(operation(&doc, "get", "/mailboxes/{id}/warmup/analytics"));
    for required in ["days", "granularity"] {
        assert!(
            names.iter().any(|name| name == required),
            "`?days=30&granularity=day` is the documented query; got {names:?}"
        );
    }
}

#[tokio::test]
async fn filter_recipes_exist_exactly_once_and_take_a_provider() {
    // The recipes are what make the placement numbers readable: a mailbox rule
    // keyed on the warmup tag files warmup mail out of the human's way. They
    // are registered by `v1/warmup.rs`, which owns the tag; this asserts the
    // route is reachable and takes its documented query, without caring which
    // module holds it. A *second* handler on the same path would not be a
    // richer surface — `utoipa-axum` refuses to build a router containing one,
    // so a duplicate front door here is a hard failure rather than a silent
    // shadowing.
    let doc = openapi().await;
    let names = parameter_names(operation(&doc, "get", "/warmup/filter_recipes"));
    assert!(
        names.iter().any(|name| name == "provider"),
        "`?provider=gmail|outlook` is the documented query; got {names:?}"
    );
    assert!(
        names.iter().any(|name| name == "mailbox_id"),
        "a recipe is only useful with the mailbox's live tag substituted"
    );
}

#[tokio::test]
async fn no_schema_here_publishes_a_number_this_product_did_not_measure() {
    // Warmup is where this temptation is strongest, and where competitors give
    // in to it: a warmup inbox rate presented as `deliverability` is the single
    // most misleading figure this product could publish.
    const FORBIDDEN: &[&str] = &[
        "deliverability",
        "deliverability_score",
        "inbox_rate",
        "sender_score",
        "reputation_score",
        "spam_score",
        "expected_open_rate",
        "health_score",
        "network_size",
        "pool_network_size",
    ];

    let doc = openapi().await;
    let rendered = serde_json::to_string(&doc["components"]["schemas"]).expect("schemas render");
    for name in [
        "WarmupAnalyticsResponse",
        "WarmupDayView",
        "WarmupTotalsView",
    ] {
        let schema = &doc["components"]["schemas"][name];
        assert!(!schema.is_null(), "{name} is not in the document");
        let properties = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{name} has properties"));
        for forbidden in FORBIDDEN {
            assert!(
                !properties.contains_key(*forbidden),
                "{name}.{forbidden} would publish a figure this product has not measured"
            );
        }
    }
    // And nowhere in the warmup views at all.
    assert!(
        !rendered.contains("\"deliverability\""),
        "no warmup schema may carry a field literally named `deliverability`"
    );
}

/// The wire shape of one log row.
///
/// List endpoints document the generic `ListEnvelope` rather than registering
/// an item schema per endpoint, so the item contract is read off the serialised
/// view — which is what a client actually receives — rather than off OpenAPI.
fn message_keys() -> Vec<String> {
    let view = tp_api::v1::warmup_messages::WarmupMessageView {
        object: "warmup_message",
        id: uuid::Uuid::now_v7(),
        sent_at: chrono::DateTime::from_timestamp(1_770_000_000, 0).expect("a real instant"),
        direction: "sent",
        pool_id: uuid::Uuid::now_v7(),
        pairing_id: None,
        sender_mailbox_id: uuid::Uuid::now_v7(),
        recipient_mailbox_id: uuid::Uuid::now_v7(),
        partner_in_this_workspace: true,
        thread_root_id: uuid::Uuid::now_v7(),
        depth: 1,
        message_id: "<a@example.test>".to_owned(),
        filter_tag: "AB23CD45".to_owned(),
        subject_template_key: Some("checkin_short".to_owned()),
        carries_tracking_domain: false,
        send_status: "sent".to_owned(),
        placement: "inbox".to_owned(),
        placement_at: None,
        placement_folder: None,
        probe_attempts: 1,
        rescued: false,
        rescued_at: None,
        marked_read_at: None,
        marked_important_at: None,
        replied_at: None,
        authentication_results: None,
    };
    serde_json::to_value(view)
        .expect("renders")
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn the_message_log_never_exposes_message_content() {
    // A warmup log is evidence that mail moved and where it landed. It is not a
    // mail reader, and `warmup_message` deliberately stores template keys
    // rather than rendered bodies.
    let keys = message_keys();
    for forbidden in ["body", "body_html", "body_text", "subject", "mime", "raw"] {
        assert!(
            !keys.iter().any(|key| key == forbidden),
            "`{forbidden}` would turn the placement log into a mail reader; got {keys:?}"
        );
    }
    assert!(keys.iter().any(|key| key == "subject_template_key"));
}

#[test]
fn a_log_row_says_what_was_observed_and_by_whom() {
    let keys = message_keys();
    for required in [
        // Where it landed, and when that was established.
        "placement",
        "placement_at",
        "placement_folder",
        // How hard we looked before saying so.
        "probe_attempts",
        // The receiver's own verdict — the one figure here that does
        // generalise beyond the pool.
        "authentication_results",
        // Whether it had to be pulled out of spam.
        "rescued",
        // Whose mailbox the other end is.
        "partner_in_this_workspace",
    ] {
        assert!(
            keys.iter().any(|key| key == required),
            "`{required}` is part of the evidence; got {keys:?}"
        );
    }
}

#[test]
fn the_message_table_really_is_partitioned_on_the_cursor_key() {
    // The cursor is `(sent_at, id)` because that is the sort *and* the
    // partition-pruning predicate. If the migration ever stops partitioning on
    // `sent_at`, the cursor's second job disappears silently.
    let schema = include_str!("../migrations/0088_warmup.sql");
    assert!(
        schema.contains("partition by range (sent_at)"),
        "warmup_message must stay RANGE-partitioned on sent_at"
    );
    assert!(
        schema.contains("primary key (id, sent_at)"),
        "the primary key is (id, sent_at): an id alone does not identify a row"
    );
}
