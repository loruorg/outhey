//! A health signal has to arrive as evidence, not as a number.
//!
//! The claim this surface makes is narrow and testable: for any mailbox that is
//! being held back, the API can say **which condition** and **by how much**. So
//! this file writes one measured signal and one unmeasured one, reads them back
//! through the real router, and asserts that everything needed to argue with the
//! result came with it — the threshold that was in force, the observed value,
//! the numerator and denominator behind it, and the distance past the threshold.
//!
//! The `no_data` half matters just as much. Two of the nine signals cannot be
//! measured for the dominant provider, and rendering them as `0.0%` or `100%`
//! reproduces exactly the "reads healthy while mail is in spam" failure the
//! design exists to kill. So an unmeasured signal must come back with a `null`
//! value, a named reason, and no fabricated distance — and it must be excluded
//! from `?attention=true`.
//!
//! Everything here needs a live database and is gated on
//! `OUTHEY_TEST_DATABASE_URL`. It skips loudly when that is unset: this
//! environment has no TCP access to Postgres (SPEC.md §6), and a suite that goes
//! red for a missing dependency teaches people to ignore red suites.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_db::WorkspaceScope;
use tp_domain::ids::{MailboxId, WorkspaceId};

struct Fleet {
    ctx: tp_app::AppCtx,
    workspace_id: WorkspaceId,
    session: String,
}

impl Fleet {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "signals").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            ctx,
        }
    }

    async fn get(&self, path: &str) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method("GET")
            .uri(path)
            .header("cookie", format!("tp_session={}", self.session))
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            )
            .body(Body::empty())
            .expect("valid request");
        let response = tp_api::router(self.ctx.clone(), None)
            .oneshot(request)
            .await
            .expect("infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// A mailbox with nothing on it but the columns the schema insists on.
    async fn mailbox(&self, email: &str) -> MailboxId {
        let id = MailboxId::new();
        let scope = WorkspaceScope::system_for(self.workspace_id);
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into mailbox (id, workspace_id, email, provider) \
             values ($1, $2, $3, 'imap_smtp')",
        )
        .bind(id.as_uuid())
        .bind(self.workspace_id.as_uuid())
        .bind(email)
        .execute(&mut *conn)
        .await
        .expect("the mailbox inserts");
        id
    }

    /// Write one computed signal, the way the evaluator would.
    async fn measured(&self, mailbox: MailboxId, key: &str, value: f64, num: i64, den: i64) {
        let scope = WorkspaceScope::system_for(self.workspace_id);
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into mailbox_health_signal \
               (id, workspace_id, mailbox_id, signal_key, state, value, numerator, \
                denominator, coverage_rate, threshold_warn, threshold_action, severity, \
                evidence_kind, evidence_count) \
             values ($1, $2, $3, $4, 'measured', $5::float8::numeric, $6, $7, 0.9200, \
                     0.020000, 0.050000, 'critical', 'bounce', $6)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(self.workspace_id.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(key)
        .bind(value)
        .bind(num)
        .bind(den)
        .execute(&mut *conn)
        .await
        .expect("the signal inserts");
    }

    /// Write one signal nobody could measure.
    async fn unmeasured(&self, mailbox: MailboxId, key: &str, reason: &str) {
        let scope = WorkspaceScope::system_for(self.workspace_id);
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into mailbox_health_signal \
               (id, workspace_id, mailbox_id, signal_key, state, no_data_reason, severity) \
             values ($1, $2, $3, $4, 'no_data', $5, 'unmeasured')",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(self.workspace_id.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(key)
        .bind(reason)
        .execute(&mut *conn)
        .await
        .expect("the signal inserts");
    }
}

fn row_for<'a>(body: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    body["data"]
        .as_array()
        .expect("a list envelope")
        .iter()
        .find(|row| row["signal_key"].as_str() == Some(key))
        .unwrap_or_else(|| panic!("no `{key}` row in {body}"))
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_observation_carries_the_condition_the_threshold_the_value_and_the_sample() {
    let url = common::require_database_url();
    let fleet = Fleet::register(common::ctx_with_database(url)).await;
    let mailbox = fleet.mailbox("ana@acme.example").await;

    // 2.4% hard bounce against a 2.0% ceiling: over, and by 0.4 points.
    fleet
        .measured(mailbox, "hard_bounce_rate", 0.024_000, 12, 500)
        .await;
    fleet
        .unmeasured(mailbox, "complaint_rate", "no_feedback_loop")
        .await;

    let (status, body) = fleet.get("/api/v1/health_signals/observations").await;
    assert_eq!(status, StatusCode::OK, "observations did not read: {body}");

    let bounce = row_for(&body, "hard_bounce_rate");
    assert_eq!(bounce["state"].as_str(), Some("measured"));
    assert_eq!(bounce["mailbox_email"].as_str(), Some("ana@acme.example"));
    assert_eq!(
        bounce["value"].as_f64(),
        Some(0.024),
        "the observed value must survive the round trip: {bounce}"
    );
    assert_eq!(
        bounce["threshold_action"].as_f64(),
        Some(0.05),
        "the threshold in force at evaluation must come back with the value, or the number \
         cannot be argued with: {bounce}"
    );
    assert_eq!(
        bounce["numerator"].as_i64(),
        Some(12),
        "a rate with no numerator is a number with no evidence: {bounce}"
    );
    assert_eq!(
        bounce["denominator"].as_i64(),
        Some(500),
        "a rate with no sample size cannot be judged: {bounce}"
    );

    // "By how much", against the warn threshold this observation is over.
    let over = bounce["distance_from_warn"]
        .as_f64()
        .unwrap_or_else(|| panic!("no distance on {bounce}"));
    assert!(
        over > 0.0,
        "2.4% against a 2.0% warn threshold must read as over, not under: {over}"
    );

    // And the catalogue's own sentence about where the number came from, so a
    // client never has to paraphrase it.
    assert!(
        bounce["source_description"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "the source sentence is what makes a signal checkable rather than trusted: {bounce}"
    );
    assert_eq!(bounce["min_sample"].as_i64(), Some(50));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_unmeasured_signal_reports_its_reason_and_never_a_number() {
    let url = common::require_database_url();
    let fleet = Fleet::register(common::ctx_with_database(url)).await;
    let mailbox = fleet.mailbox("ben@acme.example").await;
    fleet
        .measured(mailbox, "hard_bounce_rate", 0.024_000, 12, 500)
        .await;
    fleet
        .unmeasured(mailbox, "complaint_rate", "no_feedback_loop")
        .await;

    let (status, body) = fleet.get("/api/v1/health_signals/observations").await;
    assert_eq!(status, StatusCode::OK);

    let complaint = row_for(&body, "complaint_rate");
    assert_eq!(complaint["state"].as_str(), Some("no_data"));
    assert!(
        complaint["value"].is_null(),
        "an unmeasured signal rendered as a number is the exact failure this design exists \
         to kill: {complaint}"
    );
    assert_eq!(
        complaint["no_data_reason"].as_str(),
        Some("no_feedback_loop"),
        "the reason is the answer when there is no number: {complaint}"
    );
    assert!(
        complaint["distance_from_action"].is_null(),
        "a distance computed from a value nobody measured is a fabricated measurement: \
         {complaint}"
    );
    assert!(
        complaint["unmeasurable_note"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "the catalogue states why this cannot be measured; it must reach the client: \
         {complaint}"
    );

    // The attention filter ranks measured signals only.
    let (status, attention) = fleet
        .get("/api/v1/health_signals/observations?attention=true")
        .await;
    assert_eq!(status, StatusCode::OK);
    let keys: Vec<&str> = attention["data"]
        .as_array()
        .expect("a list envelope")
        .iter()
        .filter_map(|row| row["signal_key"].as_str())
        .collect();
    assert!(
        keys.contains(&"hard_bounce_rate"),
        "a measured signal over its threshold must be in the attention list: {attention}"
    );
    assert!(
        !keys.contains(&"complaint_rate"),
        "an unmeasured signal must never enter the attention ranking: {attention}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_catalogue_and_the_tally_are_a_breakdown_and_not_a_score() {
    let url = common::require_database_url();
    let fleet = Fleet::register(common::ctx_with_database(url)).await;
    let mailbox = fleet.mailbox("cara@acme.example").await;
    fleet
        .measured(mailbox, "hard_bounce_rate", 0.024_000, 12, 500)
        .await;

    let (status, catalogue) = fleet.get("/api/v1/health_signals").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the catalogue did not read: {catalogue}"
    );
    let rows = catalogue["data"].as_array().expect("a list envelope");
    assert_eq!(
        rows.len(),
        9,
        "`0086_health_signals.sql` seeds nine named conditions; the catalogue must return \
         all of them, including the ones this workspace cannot measure: {catalogue}"
    );
    assert!(
        rows.iter().all(|row| row["source_description"]
            .as_str()
            .is_some_and(|s| !s.is_empty())),
        "every signal states where its number comes from: {catalogue}"
    );

    let (status, tally) = fleet.get("/api/v1/health_signals/tally").await;
    assert_eq!(status, StatusCode::OK, "the tally did not read: {tally}");
    let counted = tally["data"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["signal_key"].as_str() == Some("hard_bounce_rate"))
        .unwrap_or_else(|| panic!("no hard_bounce_rate tally in {tally}"));
    assert_eq!(counted["severity"].as_str(), Some("critical"));
    assert_eq!(counted["mailbox_count"].as_i64(), Some(1));
    assert!(
        tally.get("score").is_none() && tally.get("band").is_none(),
        "the fleet view is a breakdown per condition; a blended headline is the thing this \
         product exists to replace: {tally}"
    );
}
