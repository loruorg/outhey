//! What the warmup numbers are allowed to claim.
//!
//! Warmup statistics are the numbers an operator uses to decide a mailbox is
//! safe to send from. That makes them the highest-consequence numbers in the
//! product, and the easiest to overstate. Three rules are asserted here, and
//! each of them has already been broken somewhere by somebody:
//!
//! 1. **Inbox placement from warmup is placement among warmup peers.** The
//!    measurement is "a message from mailbox A arrived in the inbox of mailbox
//!    B", where B is a mailbox this same operator connected. It is not a
//!    measurement of what a stranger's mail server will do. The `caveat` string
//!    saying so is a **required member of the response body**, not a line in
//!    the docs, because a client renders the body.
//!
//! 2. **No ratio without a denominator.** `placement_ratio_in_pool` is `null`
//!    when nothing has resolved. Never `0.0`, never `?? 0`. `0.0` is the claim
//!    that everything we looked for landed outside the inbox — the worst news
//!    there is — and "we have not measured yet" is not that news.
//!
//! 3. **The sample is published with the figure.** `totals` and
//!    `measured_against` are required, so the ratio always arrives next to the
//!    counts it was taken over and the pool it was taken in.
//!
//! The service-level and view-level arithmetic is unit-tested next to the code.
//! What is tested here is the **contract**: what a client is guaranteed to
//! receive. For the analytics body that is read off the OpenAPI document the
//! router actually publishes; for a list row it is read off the serialised
//! view, because list endpoints document the shared `ListEnvelope` rather than
//! registering an item schema apiece.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use axum::body::Body;
use http::Request;
use tower::ServiceExt as _;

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

fn schema(doc: &serde_json::Value, name: &str) -> serde_json::Value {
    let schema = doc["components"]["schemas"][name].clone();
    assert!(!schema.is_null(), "{name} is not in the OpenAPI document");
    schema
}

fn required(schema: &serde_json::Value) -> Vec<String> {
    schema["required"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn the_caveat_is_part_of_the_response_body_not_the_documentation() {
    let doc = openapi().await;
    let analytics = schema(&doc, "WarmupAnalyticsResponse");
    let required = required(&analytics);

    assert!(
        required.contains(&"caveat".to_owned()),
        "`caveat` must be a required member: a client renders the body, not the docs. Got {required:?}"
    );
    assert!(
        required.contains(&"measured_against".to_owned()),
        "the pool the figure was measured in travels with the figure"
    );
    assert!(
        required.contains(&"totals".to_owned()),
        "the counts the ratio was taken over travel with the ratio"
    );
}

#[tokio::test]
async fn the_placement_ratio_is_nullable_and_the_denominator_is_published() {
    let doc = openapi().await;
    let analytics = schema(&doc, "WarmupAnalyticsResponse");
    let required = required(&analytics);

    assert!(
        !required.contains(&"placement_ratio_in_pool".to_owned()),
        "the ratio must be nullable: an unmeasured ratio is not a number, and forcing it to be \
         present forces a client to invent one"
    );

    let totals = schema(&doc, "WarmupTotalsView");
    let properties = totals["properties"]
        .as_object()
        .expect("WarmupTotalsView has properties");
    assert!(
        properties.contains_key("resolved_placements"),
        "the ratio's denominator is published so nobody has to guess which counts it was over"
    );
    // And every count that makes up that denominator is published too, so a
    // client can add them and check.
    for count in [
        "landed_inbox",
        "landed_spam",
        "landed_promotions",
        "landed_other",
        "not_found",
        "still_pending",
        "sent",
    ] {
        assert!(
            properties.contains_key(count),
            "`{count}` must be published: a denominator nobody can reconstruct is a denominator \
             nobody can check"
        );
    }
}

#[tokio::test]
async fn a_day_reports_pending_separately_and_its_ratio_is_nullable() {
    let doc = openapi().await;
    let day = schema(&doc, "WarmupDayView");
    let required = required(&day);

    assert!(
        !required.contains(&"placement_ratio".to_owned()),
        "a day with nothing resolved has no ratio, and `0.0` would be a different claim"
    );
    let properties = day["properties"]
        .as_object()
        .expect("WarmupDayView has properties");
    assert!(
        properties.contains_key("still_pending"),
        "messages still being probed are their own count: they are in no placement bucket"
    );
    assert!(
        properties.contains_key("not_found"),
        "never-found is counted, not silently assumed delivered"
    );
    assert!(
        properties.contains_key("volume_capped_by"),
        "a day whose volume was capped says so; volume is capped, never faked"
    );
}

#[tokio::test]
async fn the_caveat_text_says_what_the_measurement_is_not() {
    // The caveat is generated by `tp_app::services::warmup::analytics::Caveat`.
    // Its exact wording is that module's business, but two claims must be in
    // it, because they are the difference between a number and a misleading
    // number.
    use tp_app::services::warmup::analytics::Caveat;

    let healthy = Caveat::for_pool(12, 3, 9);
    assert!(!healthy.concentrated);
    let text = healthy.text.to_lowercase();
    assert!(
        text.contains("your own warmup pool"),
        "the caveat must name where the measurement was taken: {}",
        healthy.text
    );
    assert!(
        text.contains("not a measurement of inbox placement at arbitrary recipients"),
        "the caveat must say what the number is not: {}",
        healthy.text
    );

    // A pool of one provider generalises to nothing, and the caveat escalates.
    let concentrated = Caveat::for_pool(3, 1, 2);
    assert!(
        concentrated.concentrated,
        "one provider is a concentrated pool"
    );
    assert!(
        concentrated.text.to_lowercase().contains("very little"),
        "a one-provider pool must be described as telling you very little: {}",
        concentrated.text
    );
}

#[tokio::test]
async fn granularity_is_only_ever_the_one_this_product_measures() {
    // `warmup_daily_stat` is a daily rollup. There is no hourly warmup series
    // and no weekly one. Resampling a daily rollup into an hourly curve would
    // draw a shape that was never observed.
    let doc = openapi().await;
    let analytics = schema(&doc, "WarmupAnalyticsResponse");
    let rendered = serde_json::to_string(&analytics).expect("renders");
    assert!(
        rendered.contains("granularity"),
        "the response states its granularity"
    );
    for invented in ["hour", "hourly", "minute"] {
        assert!(
            !rendered.contains(&format!("\"{invented}\"")),
            "a `{invented}` granularity would imply a measurement that was never taken"
        );
    }
}

#[tokio::test]
async fn a_missing_mailbox_is_a_404_rather_than_an_empty_log() {
    // "No warmup activity" and "wrong mailbox id" are different answers, and
    // only one of them is a reason to pull a mailbox out of rotation.
    let doc = openapi().await;
    for path in [
        "/mailboxes/{id}/warmup/messages",
        "/mailboxes/{id}/warmup/pairings",
        "/mailboxes/{id}/warmup/analytics",
    ] {
        let responses = &doc["paths"][path]["get"]["responses"];
        assert!(
            responses.get("404").is_some(),
            "{path} must be able to answer 404; an empty page for an unknown mailbox is a lie"
        );
    }
}

#[test]
fn the_pairing_log_publishes_the_shortfall_rather_than_hiding_it() {
    // List endpoints document the generic `ListEnvelope` rather than an item
    // schema per endpoint, so the item contract is read off the serialised view
    // — which is what a client actually receives.
    let view = tp_api::v1::warmup_messages::WarmupPairingView {
        object: "warmup_pairing",
        id: uuid::Uuid::now_v7(),
        paired_on: chrono::NaiveDate::from_ymd_opt(2026, 8, 4).expect("a real date"),
        direction: "sent",
        pool_id: uuid::Uuid::now_v7(),
        partner_mailbox_id: uuid::Uuid::now_v7(),
        partner_in_this_workspace: false,
        partner_esp: Some("microsoft".to_owned()),
        partner_domain: None,
        own_domain: "ours.example".to_owned(),
        planned_count: 6,
        sent_count: 4,
        pair_count_to_date: 2,
        created_at: chrono::DateTime::from_timestamp(1_770_000_000, 0).expect("a real instant"),
    };
    let rendered = serde_json::to_value(&view).expect("renders");
    let object = rendered.as_object().expect("an object");

    for field in ["planned_count", "sent_count", "pair_count_to_date"] {
        assert!(
            object.contains_key(field),
            "`{field}` is how an undersized pool becomes visible instead of being papered over"
        );
    }
    assert_eq!(
        object["planned_count"], 6,
        "the plan is published as the plan, not silently reduced to what happened"
    );
    assert_eq!(object["sent_count"], 4, "and the shortfall stays visible");

    // Another tenant's sending domain is theirs, even though an instance-pool
    // row is readable from both sides.
    assert!(
        object.contains_key("partner_in_this_workspace"),
        "the caller must be able to tell whose mailbox the partner is"
    );
    assert!(
        object["partner_domain"].is_null(),
        "a partner in another workspace does not have its sending domain published"
    );
}

// ── live database ───────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_message_log_query_runs_against_the_real_partitioned_table() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let since = chrono::DateTime::from_timestamp(0, 0).expect("the epoch");

    // The point is that the SQL parses against the real partitioned parent and
    // the keyset predicate type-checks against `(timestamptz, uuid)`. An empty
    // result for a workspace that does not exist is the correct answer.
    let rows = tp_db::repo::warmup_log::messages(
        &mut conn,
        workspace,
        mailbox,
        &tp_db::repo::warmup_log::MessageFilter {
            since,
            placement: Some("inbox".to_owned()),
            direction: Some(tp_db::repo::warmup_log::Direction::Sent),
        },
        Some((since, uuid::Uuid::now_v7())),
        true,
        10,
    )
    .await
    .expect("the message-log query runs");
    assert!(rows.is_empty(), "a workspace with no rows has no rows");

    // The ascending variant is a separate SQL string; it must parse too.
    let rows = tp_db::repo::warmup_log::messages(
        &mut conn,
        workspace,
        mailbox,
        &tp_db::repo::warmup_log::MessageFilter {
            since,
            placement: None,
            direction: None,
        },
        None,
        false,
        10,
    )
    .await
    .expect("the ascending message-log query runs");
    assert!(rows.is_empty());
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_pairing_log_query_runs_against_the_real_table() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let since = chrono::NaiveDate::from_ymd_opt(2020, 1, 1).expect("a real date");
    for (descending, after) in [(true, None), (false, Some((since, uuid::Uuid::now_v7())))] {
        let rows = tp_db::repo::warmup_log::pairings(
            &mut conn,
            tp_domain::ids::WorkspaceId::new(),
            tp_domain::ids::MailboxId::new(),
            &tp_db::repo::warmup_log::PairingFilter {
                since,
                direction: None,
            },
            after,
            descending,
            10,
        )
        .await
        .expect("the pairing-log query runs");
        assert!(rows.is_empty());
    }
}
