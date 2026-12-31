//! `POST /domains` must leave records to publish, and `GET /domains/{id}/records` must serve them.
//!
//! # The defect this closes
//!
//! `DomainService::create`'s own doc comment says "Add a sending domain **and
//! generate its record set**", and `docs/spec/research-parity.md:458` records
//! the mailbox-provider half of registrar guidance as complete on the strength
//! of "`Preset::GoogleWorkspace`/`Microsoft365` generate MX hosts, SPF
//! mechanisms, provider-specific DKIM CNAMEs and DMARC, with GET
//! /domains/{id}/records returning a zone file and a per-record `dig_command`".
//!
//! None of it ran. `records::generate` had exactly one caller —
//! `DomainService::regenerate_records` — and *that* had none outside its own
//! tests, so `domain_record_expectation` was empty on every instance that has
//! ever existed. The consequences were silent and total:
//!
//! * `GET /domains/{id}/records` answered with an empty list, so the setup
//!   screen showed an operator nothing to paste into their registrar;
//! * `DomainService::verify` evaluated the observed DNS against an empty
//!   expectation set, so a domain publishing no SPF and no DMARC had nothing to
//!   be found missing against.
//!
//! Nothing errored. The screen was simply blank, which is why a caller count
//! found it and a passing test suite did not.
//!
//! # What is asserted, and why through HTTP
//!
//! Through the real router, because the entry point is what was unwired: the
//! generator, its unit tests and the repository writer were all correct and all
//! unreachable. A test that called `regenerate_records` directly would have
//! passed on the broken tree.
//!
//! 1. Creating a Google Workspace domain leaves a record set behind, and it is
//!    the generator's set — the five Google MX hosts and the Google `include:`,
//!    not a placeholder.
//! 2. SPF and DMARC are present for a preset that knows nothing about the
//!    operator's mail provider, because those two are derivable from the domain
//!    alone. MX is *not* invented for that preset, which is the generator's
//!    stated rule and the one a wiring change is most likely to break.
//!
//! Needs a live database and is gated on `OUTHEY_TEST_DATABASE_URL`.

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

/// A registered owner and the headers a cookie-authenticated mutation needs.
struct SignedIn {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl SignedIn {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "domain-records").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn request(&self, method: &str, path: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            )
            .body(Body::from(body.to_owned()))
            .expect("valid request")
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    async fn get(&self, path: &str) -> (StatusCode, serde_json::Value) {
        self.call(self.request("GET", path, "")).await
    }

    /// `POST /domains`, returning the new domain's id.
    async fn add_domain(&self, name: &str, preset: &str) -> String {
        let (status, body) = self
            .call(self.request(
                "POST",
                "/api/v1/domains",
                &serde_json::json!({ "domain": name, "provider_preset": preset }).to_string(),
            ))
            .await;
        assert_eq!(status, StatusCode::CREATED, "domain not created: {body}");
        body["id"].as_str().expect("an id").to_owned()
    }

    /// The rows `GET /domains/{id}/records` serves, as `(record_kind, value)`.
    async fn records(&self, domain: &str) -> Vec<(String, String)> {
        let (status, body) = self.get(&format!("/api/v1/domains/{domain}/records")).await;
        assert_eq!(status, StatusCode::OK, "records did not render: {body}");
        body["data"]
            .as_array()
            .expect("a data array")
            .iter()
            .map(|row| {
                (
                    row["record_kind"].as_str().unwrap_or_default().to_owned(),
                    row["value"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }
}

/// A unique name, so two runs against one database do not collide on
/// `domain_workspace_name_idx`.
fn unique_domain(label: &str) -> String {
    format!("{label}-{}.example", uuid::Uuid::now_v7().simple())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn adding_a_google_domain_leaves_its_records_to_publish() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    let name = unique_domain("google");
    let domain = signed_in.add_domain(&name, "google_workspace").await;
    let records = signed_in.records(&domain).await;

    assert!(
        !records.is_empty(),
        "POST /domains promises to generate a record set; with none, the setup screen \
         shows the operator nothing to paste and verification has nothing to check"
    );

    let mx: Vec<&(String, String)> = records.iter().filter(|(kind, _)| kind == "mx").collect();
    assert_eq!(
        mx.len(),
        5,
        "Google publishes five MX hosts and the generator knows all five; got {mx:?}"
    );

    let spf = records
        .iter()
        .find(|(kind, _)| kind == "spf")
        .expect("an SPF record");
    assert!(
        spf.1.contains("include:_spf.google.com"),
        "the SPF record must carry Google's include, not a placeholder: {}",
        spf.1
    );
}

/// The rule most at risk from wiring generation into a new call site: `create`
/// knows the domain and the preset and nothing else, so it must produce exactly
/// what is derivable from those and refuse to invent the rest.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_unknown_provider_gets_spf_and_dmarc_and_no_invented_mx() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    let name = unique_domain("other");
    let domain = signed_in.add_domain(&name, "other").await;
    let records = signed_in.records(&domain).await;

    let kinds: Vec<&str> = records.iter().map(|(kind, _)| kind.as_str()).collect();
    assert!(
        kinds.contains(&"spf"),
        "SPF is derivable from the domain alone and must be offered: {kinds:?}"
    );

    let dmarc = records
        .iter()
        .find(|(kind, _)| kind == "dmarc")
        .expect("a DMARC record");
    assert!(
        dmarc.1.starts_with("v=DMARC1; p=none"),
        "a new domain starts on the bottom rung of the DMARC ladder, taken from the row \
         rather than hardcoded: {}",
        dmarc.1
    );

    assert!(
        !kinds.contains(&"mx"),
        "the generator must never invent an MX for a provider it was not told about — \
         a wrong record is worse than an absent one, because the operator will publish \
         it: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"dkim"),
        "no DKIM line before a key exists to put in it: {kinds:?}"
    );
}
