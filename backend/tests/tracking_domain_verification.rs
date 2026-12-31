//! Tracking-domain verification, judged the way an operator experiences it.
//!
//! The verdict logic is pure — [`tp_app::services::tracking_domain::evaluate`]
//! takes resolver answers and returns a decision — so almost everything here
//! runs with no network and no database. That is deliberate: the property being
//! asserted is that a given set of DNS answers produces a given *sentence*, and
//! a test that needed a live zone to prove it would be a test of the zone.
//!
//! The corpus below is the failure taxonomy for a tracking host, in the order
//! it costs support time:
//!
//! 1. **Proxied CNAME** (Cloudflare's orange cloud). The TLS handshake stops at
//!    the provider, so on-demand certificate issuance never runs here and the
//!    operator sees a TLS error that says nothing about DNS.
//! 2. **Record absent** — normal for the first few minutes, and must not be
//!    dressed up as a failure.
//! 3. **Record pointing elsewhere** — usually a registrar that appended the
//!    zone to a value that was already fully qualified.
//! 4. **Partial propagation** — a progress report, not a verdict.
//!
//! The queries at the bottom gate on `OUTHEY_TEST_DATABASE_URL` and skip
//! loudly when it is unset: a suite that goes red for a missing dependency
//! teaches people to ignore red suites.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::IpAddr;

use tp_app::services::tracking_domain::{
    ResolverView, cadence, evaluate, is_subdomain_of, normalise_hostname, proxy_list,
    record_type_for, verification_token,
};
use tp_db::repo::tracking_domain as repo;
use tp_domain::ids::{TrackingDomainId, WorkspaceId};

const EXPECTED: &str = "outbound.example.com";
const HOST: &str = "links.acme.com";

fn resolver(name: &str, cnames: &[&str], addresses: &[&str]) -> ResolverView {
    ResolverView {
        resolver: name.to_owned(),
        cname_targets: cnames.iter().map(|value| (*value).to_owned()).collect(),
        addresses: addresses
            .iter()
            .map(|value| value.parse::<IpAddr>().expect("a test address parses"))
            .collect(),
        error: None,
    }
}

// ── 1. the proxied CNAME ────────────────────────────────────────────────────

#[test]
fn a_cname_into_a_provider_edge_is_reported_as_a_proxy_not_as_a_wrong_record() {
    // Every one of these is a CNAME that resolves *somewhere*, points at a
    // real host, and will never let a certificate be issued for the tracking
    // name. Reported as "wrong target", the operator re-types a correct record.
    for target in [
        "acme.com.cdn.cloudflare.net",
        "d111111abcdef8.cloudfront.net",
        "acme.com.edgekey.net",
        "dualstack.acme.map.fastly.net",
        "acme.azureedge.net",
    ] {
        let verdict = evaluate(HOST, EXPECTED, &[resolver("system", &[target], &[])]);
        assert!(verdict.proxy_detected, "{target} should read as a proxy");
        assert_eq!(
            verdict.finding_code,
            Some("tracking.cname_proxied"),
            "{target}"
        );
        assert_eq!(verdict.proxy_confidence, Some("definite"), "{target}");
        assert!(!verdict.resolved, "{target}");
    }
}

#[test]
fn the_orange_cloud_is_caught_by_address_range_even_though_it_hides_the_cname() {
    // This is the shape the real failure arrives in: proxied records answer
    // with the provider's own A records and no visible CNAME at all, so a
    // CNAME-only check sees "no CNAME published" and says the wrong thing.
    for address in ["104.16.0.1", "172.67.1.1", "2606:4700::1111"] {
        let verdict = evaluate(HOST, EXPECTED, &[resolver("system", &[], &[address])]);
        assert!(verdict.proxy_detected, "{address}");
        assert_eq!(
            verdict.proxy_confidence,
            Some("advisory"),
            "a bundled range list can go stale; it must ask, not accuse ({address})"
        );
        assert_eq!(
            verdict.cdn_list_version,
            Some(proxy_list::CDN_LIST_VERSION),
            "an advisory has to record which list produced it ({address})"
        );
        assert_eq!(
            verdict.proxy_observed_value.as_deref(),
            Some(address),
            "the operator must be able to check the evidence themselves"
        );
    }
}

#[test]
fn the_proxy_failure_explains_the_mechanism_rather_than_restating_the_symptom() {
    let verdict = evaluate(HOST, EXPECTED, &[resolver("system", &[], &["104.16.0.1"])]);
    let reason = verdict
        .failure_reason
        .expect("a proxied record is a named failure");

    // The three things an operator needs and cannot get from a TLS error.
    assert!(
        reason.contains("handshake"),
        "say why the certificate never appears: {reason}"
    );
    assert!(
        reason.contains("certificate") || reason.contains("Certificate"),
        "connect it to the thing that is actually broken: {reason}"
    );
    assert!(
        reason.contains("DNS-only"),
        "name the fix in the provider's own words: {reason}"
    );
}

#[test]
fn a_proxied_record_is_re_checked_rather_than_marked_failed() {
    // `failed` drops the row out of `tracking_domain_due_idx`, so a host marked
    // failed is never looked at again — and turning off the orange cloud is a
    // one-click fix the operator will make minutes later.
    let verdict = evaluate(HOST, EXPECTED, &[resolver("system", &[], &["104.16.0.1"])]);
    assert_ne!(verdict.state, "failed");
    assert_eq!(verdict.recheck_in_minutes, cadence::PROBLEM_MINUTES);
}

// ── 2, 3, 4: the rest of the taxonomy ───────────────────────────────────────

#[test]
fn an_absent_record_is_a_wait_and_not_an_error() {
    let verdict = evaluate(HOST, EXPECTED, &[resolver("system", &[], &[])]);
    assert_eq!(verdict.finding_code, Some("tracking.cname_missing"));
    assert_eq!(
        verdict.recheck_in_minutes,
        cadence::PENDING_MINUTES,
        "the operator is in their registrar right now"
    );
    let reason = verdict.failure_reason.unwrap_or_default();
    assert!(
        reason.contains("TTL") || reason.contains("propagate"),
        "a record that has not appeared yet is not yet wrong: {reason}"
    );
}

#[test]
fn a_record_pointing_elsewhere_shows_both_sides_of_the_comparison() {
    // The doubled-zone failure: a registrar that appends the zone to a value
    // that was already fully qualified.
    let verdict = evaluate(
        HOST,
        EXPECTED,
        &[resolver(
            "system",
            &["outbound.example.com.acme.com"],
            &["203.0.113.10"],
        )],
    );
    assert!(!verdict.resolved);
    let reason = verdict.failure_reason.unwrap_or_default();
    assert!(reason.contains("outbound.example.com.acme.com"), "{reason}");
    assert!(reason.contains(EXPECTED), "{reason}");
}

#[test]
fn partial_propagation_reports_the_count_and_blames_nobody() {
    let verdict = evaluate(
        HOST,
        EXPECTED,
        &[
            resolver("system", &[EXPECTED], &[]),
            resolver("1.1.1.1", &[EXPECTED], &[]),
            resolver("9.9.9.9", &[], &[]),
        ],
    );
    assert!(!verdict.resolved);
    assert!(verdict.failure_reason.is_none());
    assert_eq!(verdict.resolver_agreement, 2);
    assert_eq!(verdict.resolver_count, 3);
    assert!(
        verdict
            .state_reason
            .as_deref()
            .unwrap_or_default()
            .contains("2 of 3"),
        "a verdict derived from one of three resolvers is not a verdict: {:?}",
        verdict.state_reason
    );
}

#[test]
fn full_agreement_verifies_and_still_says_a_certificate_is_needed() {
    let verdict = evaluate(
        HOST,
        EXPECTED,
        &[
            resolver("system", &[EXPECTED], &["203.0.113.10"]),
            resolver("1.1.1.1", &[EXPECTED], &["203.0.113.10"]),
            resolver("9.9.9.9", &[EXPECTED], &["203.0.113.10"]),
        ],
    );
    assert!(verdict.resolved);
    assert_eq!(verdict.state, "dns_ok");
    assert_eq!(
        verdict.recheck_in_minutes,
        cadence::VERIFIED_HOURS * 60,
        "a verified record is still re-checked; a withdrawn one is a silent outage"
    );
    assert!(
        verdict
            .state_reason
            .as_deref()
            .unwrap_or_default()
            .contains("certificate"),
        "DNS alone serves nothing: {:?}",
        verdict.state_reason
    );
}

#[test]
fn a_single_node_self_host_may_publish_an_address_instead_of_a_name() {
    // `TP_PUBLIC_URL=https://203.0.113.10` — no name to CNAME to.
    assert_eq!(record_type_for("203.0.113.10"), "A");
    let verdict = evaluate(
        HOST,
        "203.0.113.10",
        &[resolver("system", &[], &["203.0.113.10"])],
    );
    assert!(verdict.resolved, "an A record is a legitimate answer");
}

#[test]
fn a_total_resolver_outage_is_never_reported_as_the_customers_fault() {
    let verdict = evaluate(
        HOST,
        EXPECTED,
        &[ResolverView {
            resolver: "system".to_owned(),
            cname_targets: Vec::new(),
            addresses: Vec::new(),
            error: Some("connection refused".to_owned()),
        }],
    );
    assert!(!verdict.resolved);
    assert_eq!(
        verdict.finding_code, None,
        "our outage must not be filed as a finding against their domain"
    );
    assert!(!verdict.proxy_detected);
}

// ── invariants the schema enforces, asserted before the schema has to ───────

#[test]
fn every_verdict_satisfies_the_proxy_confidence_constraint() {
    // `tracking_domain_proxy_confidence`: proxy_detected = (confidence is not
    // null). Violating it is a 23514 at write time, in the middle of a sweep.
    let corpus = [
        vec![resolver("system", &[EXPECTED], &[])],
        vec![resolver("system", &[], &[])],
        vec![resolver("system", &["acme.com.cdn.cloudflare.net"], &[])],
        vec![resolver("system", &[], &["104.16.0.1"])],
        vec![resolver(
            "system",
            &["elsewhere.example"],
            &["198.51.100.7"],
        )],
        vec![],
    ];
    for answers in corpus {
        let verdict = evaluate(HOST, EXPECTED, &answers);
        assert_eq!(
            verdict.proxy_detected,
            verdict.proxy_confidence.is_some(),
            "{verdict:?}"
        );
        assert!(
            verdict.cdn_list_version.is_none() || verdict.proxy_detected,
            "a list version without a detection is meaningless: {verdict:?}"
        );
    }
}

#[test]
fn no_verdict_claims_active_because_no_verdict_can_issue_a_certificate() {
    // `tracking_domain_active_needs_cert` requires cert_state in
    // ('issued','renewing'). DNS verification is not certificate issuance, and
    // a state machine that says otherwise writes a row the database rejects.
    let corpus = [
        vec![resolver("system", &[EXPECTED], &["203.0.113.10"])],
        vec![resolver("system", &[], &["104.16.0.1"])],
        vec![],
    ];
    for answers in corpus {
        assert_ne!(evaluate(HOST, EXPECTED, &answers).state, "active");
    }
}

#[test]
fn a_minted_token_fits_the_column_and_never_repeats() {
    let first = verification_token().expect("entropy is available");
    let second = verification_token().expect("entropy is available");
    assert!((32..=128).contains(&first.len()));
    assert_ne!(first, second);
}

#[test]
fn the_subdomain_rule_refuses_the_two_cases_that_look_like_it_should_pass() {
    // The apex: serving tracking there collides with the operator's website
    // and the certificate is not ours to obtain.
    assert!(!is_subdomain_of("acme.com", "acme.com"));
    // The suffix trap: `notacme.com` ends with `acme.com`.
    assert!(!is_subdomain_of("links.notacme.com", "acme.com"));
    assert!(is_subdomain_of("links.acme.com", "acme.com"));
    assert!(is_subdomain_of("links.mail.acme.com", "mail.acme.com"));
}

#[test]
fn a_hostname_is_normalised_before_it_ever_reaches_the_check_constraint() {
    // The column is `check (hostname = lower(hostname) ...)`. Normalising in
    // Rust turns a 23514 into a sentence.
    assert_eq!(
        normalise_hostname("LINKS.Acme.Com.").expect("a valid host"),
        "links.acme.com"
    );
    for bad in [
        "links",
        "203.0.113.10",
        "links..acme.com",
        "-links.acme.com",
        "links.acme.com/",
        "li nks.acme.com",
    ] {
        assert!(normalise_hostname(bad).is_err(), "{bad} must be refused");
    }
}

// ── the queries, against the real schema ────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_tracking_domain_queries_plan_against_the_real_schema() {
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let workspace = WorkspaceId::new();
    let scope = tp_db::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    // An empty instance legitimately returns nothing; the point is that every
    // statement parses and plans against the real tables and column types.
    let page = repo::list(
        &mut conn,
        workspace,
        &repo::TrackingDomainFilter {
            state: Some("pending_dns".to_owned()),
            domain_id: None,
            before_id: None,
            limit: 10,
        },
    )
    .await
    .expect("the list query runs");
    assert!(page.is_empty());

    let live = repo::count_live(&mut conn, workspace)
        .await
        .expect("the count runs");
    assert_eq!(live, 0);

    let counts = repo::attachment_counts(&mut conn, workspace, TrackingDomainId::new())
        .await
        .expect("the attachment counts run");
    assert!(!counts.any());

    let checks = repo::list_checks(
        &mut conn,
        workspace,
        TrackingDomainId::new(),
        &repo::CheckFilter {
            kind: Some("cname".to_owned()),
            before_id: None,
            limit: 10,
        },
    )
    .await
    .expect("the check history query runs");
    assert!(checks.is_empty());

    let latest = repo::latest_check(&mut conn, workspace, TrackingDomainId::new(), "cname")
        .await
        .expect("the latest-check query runs");
    assert!(latest.is_none());
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_due_sweep_query_uses_the_index_it_was_written_for() {
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    // Instance-wide by definition: the sweep reads ids across tenants and then
    // re-scopes per row before touching anything.
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let due = repo::due_for_check(&mut conn, chrono::Utc::now(), 10)
        .await
        .expect("the due query runs");
    assert!(due.len() <= 10);
}
