//! The board, end to end, through the real router.
//!
//! What this file protects, in order of how much it would cost to get wrong:
//!
//! 1. **A deal change emits its webhook event.** The handoff to a real CRM is
//!    "subscribe to `deal_created`, `deal_stage_changed`, `deal_won` and
//!    `deal_lost` and you get the campaign, the step, the variant and the exact
//!    reply". That sentence is a claim until an `event` row exists, in the same
//!    transaction as the move, carrying the attribution. So the move test reads
//!    the `event` table directly rather than trusting the handler.
//! 2. **The rollups are counted, not estimated.** The board header sums the
//!    `value_amount` operators typed. Empty columns appear as empty columns.
//! 3. **Terminal stages are a human decision.** `MoveSource::Human` is what the
//!    HTTP route records, and the service refuses anything else past the entry
//!    column. A pipeline that reports meetings nobody booked is worse than no
//!    pipeline, so the classification path may open a deal and stop there.
//! 4. **Retiring a pipeline does not shred attribution.** A `DELETE` on a
//!    pipeline that still holds deals is refused unless the caller says where
//!    the deals go.
//!
//! Everything here needs a live database and is gated on
//! `OUTHEY_TEST_DATABASE_URL`. It skips loudly when that is unset: this
//! environment has no TCP access to Postgres (SPEC.md §6), and a suite that goes
//! red for a missing dependency teaches people to ignore red suites.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed because a skip nobody can see is indistinguishable
// from a pass.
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

fn unique_key(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::now_v7())
}

/// A registered owner, their workspace, and the headers a cookie-authenticated
/// mutation needs.
struct SignedIn {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl SignedIn {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "crm-board").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn request(&self, method: &str, path: &str, key: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            );
        if let Some(key) = key {
            builder = builder.header(tp_api::extract::idempotency::HEADER, key);
        }
        builder
            .body(Body::from(body.to_owned()))
            .expect("valid request")
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, bool, serde_json::Value) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let replayed = response
            .headers()
            .get(tp_api::extract::idempotency::REPLAY_HEADER)
            .is_some_and(|value| value == "true");
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, replayed, body)
    }

    async fn get(&self, path: &str) -> (StatusCode, serde_json::Value) {
        let (status, _, body) = self.call(self.request("GET", path, None, "")).await;
        (status, body)
    }

    async fn post(&self, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let (status, _, body) = self
            .call(self.request("POST", path, Some(&unique_key("crm")), body))
            .await;
        (status, body)
    }

    /// The `event` rows appended for one deal, oldest first.
    async fn events_for(&self, deal_id: &str) -> Vec<(String, serde_json::Value)> {
        let uuid: uuid::Uuid = deal_id.parse().expect("a deal id is a uuid");
        sqlx::query_as::<_, (String, serde_json::Value)>(
            "select type, data from event \
              where workspace_id = $1 and resource_type = 'deal' and resource_id = $2 \
              order by occurred_at, id",
        )
        .bind(self.workspace_id.as_uuid())
        .bind(uuid)
        .fetch_all(self.ctx.pool())
        .await
        .expect("the event log reads")
    }

    /// Build a four-column board and return `(pipeline_id, stage ids in order)`.
    async fn build_board(&self) -> (String, Vec<String>) {
        let (status, pipeline) = self
            .post(
                "/api/v1/crm/pipelines",
                r#"{
                    "name": "Outbound board",
                    "auto_create_deals": true,
                    "default_currency": "usd",
                    "stages": [
                        {"name": "Replied", "probability_pct": 10},
                        {"name": "In conversation", "probability_pct": 25},
                        {"name": "Won", "probability_pct": 100, "is_won": true},
                        {"name": "Lost", "probability_pct": 0, "is_lost": true}
                    ]
                }"#,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "the pipeline was not created: {pipeline}"
        );
        let id = pipeline["id"].as_str().expect("an id").to_owned();
        let stages: Vec<String> = pipeline["stages"]
            .as_array()
            .expect("stages")
            .iter()
            .map(|stage| stage["id"].as_str().expect("a stage id").to_owned())
            .collect();
        assert_eq!(stages.len(), 4);
        assert!(
            pipeline["stages"][0]["entry_stage"]
                .as_bool()
                .unwrap_or(false),
            "the first column is the entry stage — the one automation may open a deal in"
        );
        assert!(
            !pipeline["stages"][2]["entry_stage"]
                .as_bool()
                .unwrap_or(true),
            "`Won` is not an entry stage, or a classifier could close deals by opening them"
        );
        (id, stages)
    }

    async fn open_deal(&self, pipeline: &str, stage: &str, title: &str, value: i64) -> String {
        let (status, deal) = self
            .post(
                "/api/v1/crm/deals",
                &format!(
                    r#"{{"pipeline_id":"{pipeline}","stage_id":"{stage}","title":"{title}",
                        "value_amount":{value},"value_currency":"usd"}}"#
                ),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "deal not created: {deal}");
        deal["id"].as_str().expect("an id").to_owned()
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_board_reports_every_column_including_the_empty_ones() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;

    signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 250_000)
        .await;
    signed_in
        .open_deal(&pipeline, &stages[0], "Globex", 100_000)
        .await;

    let (status, board) = signed_in
        .get(&format!("/api/v1/crm/pipelines/{pipeline}/board"))
        .await;
    assert_eq!(status, StatusCode::OK, "the board did not render: {board}");

    let columns = board["columns"].as_array().expect("columns");
    assert_eq!(
        columns.len(),
        4,
        "a column with no deals must still be a column, or the operator cannot drop a card into it"
    );
    assert_eq!(columns[0]["deal_count"].as_i64(), Some(2));
    assert_eq!(
        columns[0]["value_total"].as_i64(),
        Some(350_000),
        "the header sums the values operators typed, in minor units"
    );
    assert_eq!(columns[1]["deal_count"].as_i64(), Some(0));
    assert_eq!(columns[1]["value_total"].as_i64(), Some(0));
    assert_eq!(board["open_deals"].as_i64(), Some(2));
    assert_eq!(board["open_value_total"].as_i64(), Some(350_000));
    assert_eq!(board["currency"].as_str(), Some("usd"));
    assert!(
        board.get("weighted_value").is_none(),
        "the board must not publish a weighted figure; a guess times a guess is still a guess"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn moving_a_deal_to_won_emits_the_events_a_handoff_depends_on() {
    // The claim in the docs is that an operator who keeps their deals in
    // Salesforce can subscribe to `deal_*` and never touch this board. That is
    // only true if the events exist and carry the attribution, so this reads the
    // log rather than the response.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 250_000)
        .await;

    let won = &stages[2];
    let (status, moved) = signed_in
        .post(
            &format!("/api/v1/crm/deals/{deal}/move"),
            &format!(r#"{{"stage_id":"{won}","note":"they signed"}}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the move failed: {moved}");
    assert_eq!(
        moved["status"].as_str(),
        Some("won"),
        "status follows the stage's terminality rather than being set separately"
    );
    assert!(
        moved["closed_at"].is_string(),
        "a deal in a terminal column has closed"
    );

    let events = signed_in.events_for(&deal).await;
    let kinds: Vec<&str> = events.iter().map(|(kind, _)| kind.as_str()).collect();
    assert!(
        kinds.contains(&"deal_created"),
        "opening a deal must announce itself: {kinds:?}"
    );
    assert!(
        kinds.contains(&"deal_stage_changed"),
        "a stage change that tells nobody makes the CRM handoff a claim rather than a mechanism: \
         {kinds:?}"
    );
    assert!(
        kinds.contains(&"deal_won"),
        "closing a deal won is the event an operator's revenue reporting keys on: {kinds:?}"
    );

    let (_, payload) = events
        .iter()
        .find(|(kind, _)| kind == "deal_stage_changed")
        .expect("the stage change is in the log");
    assert!(
        payload["attribution"].is_object(),
        "the payload without attribution is a row a spreadsheet could hold: {payload}"
    );
    assert_eq!(payload["moved_by"].as_str(), Some("human"));
    assert_eq!(payload["from_stage_id"].as_str(), Some(stages[0].as_str()));

    // And the history says who moved it and why.
    let (status, history) = signed_in
        .get(&format!("/api/v1/crm/deals/{deal}/history"))
        .await;
    assert_eq!(status, StatusCode::OK, "history did not read: {history}");
    let rows = history["data"].as_array().expect("history rows");
    assert_eq!(rows.len(), 2, "opened, then moved");
    assert_eq!(rows[1]["source"].as_str(), Some("human"));
    assert!(
        rows[0]["left_at"].is_string(),
        "the interval a deal spent in the first column is closed once it leaves it"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_move_replays_rather_than_writing_a_second_interval() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in.open_deal(&pipeline, &stages[0], "Acme", 0).await;

    let key = unique_key("move");
    let path = format!("/api/v1/crm/deals/{deal}/move");
    let body = format!(r#"{{"stage_id":"{}","note":null}}"#, stages[1]);

    let (first, first_replayed, first_body) = signed_in
        .call(signed_in.request("POST", &path, Some(&key), &body))
        .await;
    assert_eq!(first, StatusCode::OK, "the first move failed: {first_body}");
    assert!(!first_replayed);

    // The client's connection dropped and it sent the identical request again.
    let (second, second_replayed, second_body) = signed_in
        .call(signed_in.request("POST", &path, Some(&key), &body))
        .await;
    assert_eq!(second, StatusCode::OK);
    assert!(
        second_replayed,
        "a retry must be labelled a replay: {second_body}"
    );

    let (_, history) = signed_in
        .get(&format!("/api/v1/crm/deals/{deal}/history"))
        .await;
    assert_eq!(
        history["data"].as_array().expect("rows").len(),
        2,
        "the retry executed a second time; a subscriber would see two stage changes for one move"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_move_with_no_idempotency_key_is_refused_before_anything_is_written() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in.open_deal(&pipeline, &stages[0], "Acme", 0).await;

    let (status, _, body) = signed_in
        .call(signed_in.request(
            "POST",
            &format!("/api/v1/crm/deals/{deal}/move"),
            None,
            &format!(r#"{{"stage_id":"{}"}}"#, stages[1]),
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("Idempotency-Key"),
        "the refusal must name the header the caller is missing: {body}"
    );

    // The status code alone does not earn the name. The first time this ran
    // against a database the response was a **deal object**: the route was
    // wired to `MaybeIdempotent`/`run_optional`, so a keyless move went
    // through, and a client that retried a timed-out request moved the deal
    // twice — two `deal_stage_history` intervals and two `deal_stage_changed`
    // deliveries, because `move_to_stage` does not compare the current stage
    // with the requested one. So the state is read back, not inferred.
    let (_, deal_now) = signed_in.get(&format!("/api/v1/crm/deals/{deal}")).await;
    assert_eq!(
        deal_now["stage_id"].as_str(),
        Some(stages[0].as_str()),
        "the refused move moved the deal anyway: {deal_now}"
    );
    let (_, history) = signed_in
        .get(&format!("/api/v1/crm/deals/{deal}/history"))
        .await;
    assert_eq!(
        history["data"].as_array().expect("rows").len(),
        1,
        "the refused move wrote a stage-history interval anyway: {history}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_pipeline_that_still_holds_deals_is_not_deleted_out_from_under_them() {
    // Deleting the deals would erase the campaign, step and variant that
    // justified the spend — the one thing this pipeline has that a spreadsheet
    // does not. So the caller says where they go, or the request is refused.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 250_000)
        .await;

    let (status, body) = {
        let (status, _, body) = signed_in
            .call(signed_in.request(
                "DELETE",
                &format!("/api/v1/crm/pipelines/{pipeline}"),
                None,
                "",
            ))
            .await;
        (status, body)
    };
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("move_deals_to"),
        "the refusal must tell the caller how to proceed: {body}"
    );

    // Naming a destination moves them and archives the pipeline.
    let (other, other_stages) = {
        let (status, created) = signed_in
            .post(
                "/api/v1/crm/pipelines",
                r#"{"name":"Second board","stages":[{"name":"New"},{"name":"Closed","is_won":true}]}"#,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["id"].as_str().expect("an id").to_owned();
        let stages: Vec<String> = created["stages"]
            .as_array()
            .expect("stages")
            .iter()
            .map(|stage| stage["id"].as_str().expect("id").to_owned())
            .collect();
        (id, stages)
    };

    let (status, _, body) = signed_in
        .call(signed_in.request(
            "DELETE",
            &format!("/api/v1/crm/pipelines/{pipeline}?move_deals_to={other}"),
            None,
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (_, board) = signed_in
        .get(&format!("/api/v1/crm/pipelines/{other}/board"))
        .await;
    // Printing `board` is not decoration. Read against a real database the
    // first time, this assertion failed as a bare `left: None, right:
    // Some(...)` — which reads like "the deal did not arrive" and was in fact
    // `GET /board` answering `500`, because `sum(int8)` is `numeric` and the
    // row would not decode. A message-less `assert_eq!` on a field of a JSON
    // body cannot distinguish a wrong value from no body at all.
    assert_eq!(
        board["columns"][0]["stage_id"].as_str(),
        Some(other_stages[0].as_str()),
        "the destination's entry column is the board's first column: {board}"
    );
    assert_eq!(
        board["columns"][0]["deal_count"].as_i64(),
        Some(1),
        "the deal landed in the destination's entry column with its attribution intact: {board}"
    );
    assert_eq!(
        board["open_value_total"].as_i64(),
        Some(250_000),
        "the moved deal's stated value moved with it: {board}"
    );

    let (_, pipelines) = signed_in.get("/api/v1/crm/pipelines").await;
    let names: Vec<&str> = pipelines["data"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert!(
        !names.contains(&"Outbound board"),
        "an archived pipeline is off the board list: {names:?}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_bulk_move_reports_what_it_actually_changed() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let first = signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 100)
        .await;
    let second = signed_in
        .open_deal(&pipeline, &stages[0], "Globex", 200)
        .await;
    // An id from nowhere: the count must reflect rows changed, not ids sent.
    let stranger = uuid::Uuid::now_v7();

    let (status, result) = signed_in
        .post(
            "/api/v1/crm/deals/bulk",
            &format!(
                r#"{{"ids":["{first}","{second}","{stranger}"],"action":"move",
                     "params":{{"stage_id":"{}"}}}}"#,
                stages[1]
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        result["requested"].as_i64(),
        Some(3),
        "`requested` echoes the ids sent, so a caller can compute the shortfall: {result}"
    );
    assert_eq!(
        result["affected"].as_i64(),
        Some(2),
        "a partial result is reported rather than rounded up to what was asked for: {result}"
    );

    let (_, board) = signed_in
        .get(&format!("/api/v1/crm/pipelines/{pipeline}/board"))
        .await;
    assert_eq!(
        board["columns"][0]["deal_count"].as_i64(),
        Some(0),
        "both deals left the entry column: {board}"
    );
    assert_eq!(
        board["columns"][1]["deal_count"].as_i64(),
        Some(2),
        "both deals arrived in the named column: {board}"
    );

    // The history is the part a bulk move is easiest to get wrong in the way
    // nobody sees. Writing one row per **id sent** rather than per deal
    // **changed** put the stranger's id in front of `deal_stage_history_deal_fk`
    // and failed the whole request with `500`; writing a row with a null
    // `from_stage_id` would leave the board's own duration report unable to say
    // which column a card came from. Both are checked on a real deal, because
    // the count above would pass with either.
    for (deal, name) in [(&first, "Acme"), (&second, "Globex")] {
        let (status, history) = signed_in
            .get(&format!("/api/v1/crm/deals/{deal}/history"))
            .await;
        assert_eq!(status, StatusCode::OK, "history did not read for {name}");
        let rows = history["data"].as_array().expect("history rows");
        assert_eq!(
            rows.len(),
            2,
            "{name}: opened, then bulk-moved — one interval each, and no second \
             interval for one move: {history}"
        );
        assert_eq!(
            rows[1]["stage_id"].as_str(),
            Some(stages[1].as_str()),
            "{name}: the new interval is in the column the move named: {history}"
        );
        assert_eq!(
            rows[1]["from_stage_id"].as_str(),
            Some(stages[0].as_str()),
            "{name}: a bulk move records where the card came from, exactly as a single move \
             does; a null here is a duration report that cannot attribute the time: {history}"
        );
        assert!(
            rows[0]["left_at"].is_string(),
            "{name}: the entry-column interval closed when the bulk move left it: {history}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_bulk_move_with_no_idempotency_key_is_refused_before_anything_is_written() {
    // The same contract as the single move, and the more expensive one to lose:
    // a keyless retry of a five-hundred-deal move appends a second
    // stage-history interval to every one of them. `web/src/components/crm/
    // api.ts` posts here through `apiAction`, which always mints a key, so this
    // costs the shipped client nothing and only refuses a caller that has not
    // thought about retries.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in.open_deal(&pipeline, &stages[0], "Acme", 0).await;

    let (status, _, body) = signed_in
        .call(signed_in.request(
            "POST",
            "/api/v1/crm/deals/bulk",
            None,
            &format!(
                r#"{{"ids":["{deal}"],"action":"move","params":{{"stage_id":"{}"}}}}"#,
                stages[1]
            ),
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("Idempotency-Key"),
        "the refusal must name the header the caller is missing: {body}"
    );

    // "before anything is written" is the half of the name a status code cannot
    // check. The extractor refuses ahead of the handler, so the deal has not
    // moved and its history still holds only the interval `open_deal` wrote.
    let (_, history) = signed_in
        .get(&format!("/api/v1/crm/deals/{deal}/history"))
        .await;
    assert_eq!(
        history["data"].as_array().expect("rows").len(),
        1,
        "the refused bulk move wrote a stage-history interval anyway: {history}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn editing_a_deal_cannot_smuggle_a_stage_change_past_the_history() {
    // `PATCH` has no `stage_id`. If one ever appears, a stage change would land
    // without a history interval and without `deal_stage_changed`, and the
    // subscriber's CRM would silently diverge from the board.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 100)
        .await;

    let (status, _, updated) = signed_in
        .call(signed_in.request(
            "PATCH",
            &format!("/api/v1/crm/deals/{deal}"),
            None,
            &format!(
                r#"{{"title":"Acme — renamed","value_amount":500000,"stage_id":"{}"}}"#,
                stages[2]
            ),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["title"].as_str(), Some("Acme — renamed"));
    assert_eq!(updated["value_amount"].as_i64(), Some(500_000));
    assert_eq!(
        updated["stage_id"].as_str(),
        Some(stages[0].as_str()),
        "a `stage_id` in a PATCH body is ignored; moving is POST /move, which writes the history \
         row and emits the event"
    );
    assert_eq!(updated["status"].as_str(), Some("open"));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_attribution_report_reads_once_a_deal_exists() {
    // `GET /crm/attribution` is the report design-api.md §4.18 calls the one a
    // general-purpose CRM cannot produce without an integration project, and it
    // answered `500` on every workspace that had opened a deal.
    //
    // The reason it was invisible: `value_amount` is `bigint`, `sum(int8)` is
    // `numeric`, and `CampaignAttribution.won_value` is `i64` — so the row
    // failed to decode. With **no** deals in the window the `group by` returns
    // no rows, nothing is decoded, and the endpoint answers `200` with an empty
    // list. It worked on exactly the instances where nobody could tell.
    //
    // So this opens a deal first and closes it won. An empty-workspace
    // assertion here would have passed against the bug.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let (pipeline, stages) = signed_in.build_board().await;
    let deal = signed_in
        .open_deal(&pipeline, &stages[0], "Acme", 250_000)
        .await;

    let (status, moved) = signed_in
        .post(
            &format!("/api/v1/crm/deals/{deal}/move"),
            &format!(r#"{{"stage_id":"{}","note":null}}"#, stages[2]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the move failed: {moved}");

    let (status, report) = signed_in.get("/api/v1/crm/attribution").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the attribution report did not render: {report}"
    );
    let rows = report["data"].as_array().expect("attribution rows");
    assert_eq!(
        rows.len(),
        1,
        "one deal with no campaign is one `null` group, not zero groups and not two: {report}"
    );
    assert_eq!(
        rows[0]["deals"].as_i64(),
        Some(1),
        "deals are counted from rows: {report}"
    );
    assert_eq!(
        rows[0]["won"].as_i64(),
        Some(1),
        "the deal moved to a terminal won column, so it is won here too: {report}"
    );
    assert_eq!(
        rows[0]["won_value"].as_i64(),
        Some(250_000),
        "the won value is the operator's stated amount in minor units, decoded as an integer \
         rather than left as the `numeric` Postgres widens `sum(int8)` to: {report}"
    );
    assert_eq!(
        report["days"].as_i64(),
        Some(90),
        "a number is never published without the window it covers: {report}"
    );
}
