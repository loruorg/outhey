//! The tracking-domain HTTP surface: refusals, contract, and the sentences the
//! product is judged on.
//!
//! Everything here runs with **no database in reach** — the pool points at a
//! port nothing listens on (SPEC.md §6) — so a `401` also proves the refusal
//! costs no query and cannot be bypassed by a database that is slow, empty or
//! lying.
//!
//! The certificate assertions are the ones worth reading. A tracking domain
//! whose DNS is perfect and whose certificate is missing **serves nothing**:
//! every tracked link in every message on that host fails. The API has to say
//! which subsystem owns the certificate, including when the honest answer is
//! "a proxy in front of this process, which cannot be inspected from here".

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_app::config::AppConfig;
use tp_app::services::tracking_domain::{CertificateOwner, CertificateStatus};

async fn call(method: &str, path: &str) -> (StatusCode, serde_json::Value) {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .expect("a valid request");
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("the body reads");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

const ID: &str = "01923f4a-0000-7000-8000-000000000001";

#[tokio::test]
async fn every_tracking_domain_endpoint_refuses_an_unauthenticated_caller() {
    let routes = [
        ("GET", "/api/v1/tracking_domains".to_owned()),
        ("POST", "/api/v1/tracking_domains".to_owned()),
        ("GET", format!("/api/v1/tracking_domains/{ID}")),
        ("DELETE", format!("/api/v1/tracking_domains/{ID}")),
        ("POST", format!("/api/v1/tracking_domains/{ID}/verify")),
        ("GET", format!("/api/v1/tracking_domains/{ID}/certificate")),
        ("GET", format!("/api/v1/tracking_domains/{ID}/checks")),
    ];
    for (method, path) in routes {
        let (status, body) = call(method, &path).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} answered {status}"
        );
        assert_eq!(body["code"], "unauthenticated", "{method} {path}");
    }
}

#[tokio::test]
async fn the_tracking_domain_surface_is_in_the_openapi_contract() {
    let (status, document) = call("GET", "/api/v1/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");

    for (path, method) in [
        ("/tracking_domains", "get"),
        ("/tracking_domains", "post"),
        ("/tracking_domains/{tracking_domain_id}", "get"),
        ("/tracking_domains/{tracking_domain_id}", "delete"),
        ("/tracking_domains/{tracking_domain_id}/verify", "post"),
        ("/tracking_domains/{tracking_domain_id}/certificate", "get"),
        ("/tracking_domains/{tracking_domain_id}/checks", "get"),
    ] {
        let entry = paths
            .get(path)
            .unwrap_or_else(|| panic!("{path} is documented"));
        assert!(entry.get(method).is_some(), "{method} {path} is documented");
    }
}

#[tokio::test]
async fn the_documented_error_codes_exist_in_the_catalogue() {
    let (status, document) = call("GET", "/api/v1/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    // The two codes design-api.md §4.8.7 names for this resource have to be
    // real codes, not prose: clients branch on them.
    let codes = tp_api::error::ErrorCode::ALL
        .iter()
        .map(|code| code.as_str())
        .collect::<Vec<_>>();
    assert!(codes.contains(&"tracking_domain_not_subdomain"));
    assert!(codes.contains(&"tracking_domain_not_ready"));
    assert!(document["paths"].is_object());
}

// ── certificate honesty ─────────────────────────────────────────────────────

fn row(cert_state: &str, state: &str) -> tp_db::repo::tracking_domain::TrackingDomainRow {
    let now = chrono::Utc::now();
    tp_db::repo::tracking_domain::TrackingDomainRow {
        id: tp_domain::ids::TrackingDomainId::new(),
        workspace_id: tp_domain::ids::WorkspaceId::new(),
        domain_id: tp_domain::ids::DomainId::new(),
        hostname: "links.acme.com".to_owned(),
        state: state.to_owned(),
        state_reason: None,
        record_type: "CNAME".to_owned(),
        expected_target: "outbound.example.com".to_owned(),
        verification_token: "x".repeat(43),
        dns_verified_at: None,
        well_known_verified_at: None,
        last_verify_attempt_at: None,
        verification_failure_reason: None,
        cert_mode: "acme_http01".to_owned(),
        cert_state: cert_state.to_owned(),
        cert_issued_at: None,
        cert_expires_at: None,
        cert_serial: None,
        cert_issuer: None,
        cert_last_error: None,
        cert_renewal_alert_sent_at: None,
        observed_cert_subject: None,
        observed_cert_sans: Vec::new(),
        observed_cert_expires_at: None,
        proxy_detected: false,
        proxy_confidence: None,
        proxy_observed_value: None,
        cdn_list_version: None,
        warm_in_warmup: false,
        next_check_at: now,
        created_by: None,
        created_at: now,
        updated_at: now,
    }
}

#[test]
fn a_verified_domain_with_no_certificate_is_not_reported_as_serving() {
    let config = AppConfig::for_tests();
    let status = CertificateStatus::new(&row("none", "dns_ok"), &config, chrono::Utc::now());
    assert!(
        !status.serving,
        "DNS agreeing is not a certificate, and a link without one fails"
    );
}

#[test]
fn a_proxy_terminated_instance_says_it_cannot_see_the_certificate() {
    // The default build is not the TLS edge: `TP_ACME_ENABLED` is off and the
    // bundled Caddy profile issues on demand without reporting back. Claiming
    // "no certificate" would be wrong; claiming "issued" would be a fabrication.
    let mut config = AppConfig::for_tests();
    config.features.acme_enabled = false;
    let status = CertificateStatus::new(&row("none", "dns_ok"), &config, chrono::Utc::now());
    assert_eq!(status.owner, CertificateOwner::Proxy);
    assert!(
        status.detail.contains("not visible here"),
        "say plainly that this instance cannot see it: {}",
        status.detail
    );
    assert!(
        status.detail.contains("proxied"),
        "and name the failure that breaks on-demand issuance: {}",
        status.detail
    );
}

#[test]
fn an_app_terminated_instance_names_the_challenge_that_has_to_reach_it() {
    let mut config = AppConfig::for_tests();
    config.features.acme_enabled = true;
    let status = CertificateStatus::new(&row("none", "dns_ok"), &config, chrono::Utc::now());
    assert_eq!(status.owner, CertificateOwner::App);
    assert!(
        status.detail.contains("port 80"),
        "HTTP-01 needs port 80 open; that is the whole failure: {}",
        status.detail
    );
}

#[test]
fn issuance_before_dns_verification_is_explained_rather_than_reported_as_broken() {
    let mut config = AppConfig::for_tests();
    config.features.acme_enabled = true;
    let status = CertificateStatus::new(&row("none", "pending_dns"), &config, chrono::Utc::now());
    assert!(
        status.detail.contains("does not start until"),
        "the order of operations is the answer here: {}",
        status.detail
    );
}

#[test]
fn a_failing_certificate_says_what_the_recipient_sees() {
    let config = AppConfig::for_tests();
    for state in ["failed", "expired", "renewal_failing"] {
        let status = CertificateStatus::new(&row(state, "active"), &config, chrono::Utc::now());
        assert!(!status.serving, "{state}");
        assert!(
            status.detail.contains("browser warning"),
            "a broken-TLS tracking link is worse than no tracking ({state}): {}",
            status.detail
        );
    }
}

#[test]
fn an_issued_certificate_reports_its_remaining_life() {
    let config = AppConfig::for_tests();
    let now = chrono::Utc::now();
    let mut issued = row("issued", "active");
    issued.cert_expires_at = Some(now + chrono::Duration::days(45));
    let status = CertificateStatus::new(&issued, &config, now);
    assert!(status.serving);
    assert_eq!(status.days_remaining, Some(45));
    assert!(status.detail.contains("45"), "{}", status.detail);
}

#[test]
fn a_certificate_inside_the_renewal_window_says_renewal_is_due() {
    // Alerting fires 20 days out, not on expiry day (`tracking_domain_cert_
    // expiry_idx` exists for exactly this).
    let config = AppConfig::for_tests();
    let now = chrono::Utc::now();
    let mut issued = row("issued", "active");
    issued.cert_expires_at = Some(now + chrono::Duration::days(15));
    let status = CertificateStatus::new(&issued, &config, now);
    assert!(
        status.detail.contains("Renewal is due"),
        "{}",
        status.detail
    );
}
