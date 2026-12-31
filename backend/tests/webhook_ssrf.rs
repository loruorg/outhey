//! Outbound webhook delivery is refused before it connects to anywhere it
//! should not.
//!
//! A webhook URL is attacker-supplied by definition: any workspace member can
//! type one into a form, and design-ops-security.md §11 lists "member points a
//! webhook at `169.254.169.254`" as a named threat. So the tests here drive the
//! **real** delivery path — `tp_app::services::webhook::deliver_once` — against
//! the **real** egress guard, and assert two things at once:
//!
//! 1. nothing connects, and
//! 2. the refusal is *recorded* as a `blocked_ssrf` attempt naming the range,
//!    because a refusal an operator cannot see is a bug report they cannot
//!    answer.
//!
//! Nothing here touches the network. The resolver is a fixture; the addresses
//! that would be dialled never are.
//!
//! # What is deliberately not tested here
//!
//! A successful delivery to a local listener. `EgressPolicy::allowed_ports`
//! restricts `Purpose::Webhook` to ports 80 and 443, and a test cannot bind
//! either without root, so an end-to-end success would have to weaken the very
//! policy it is meant to exercise. The success path is covered by the unit
//! tests around the envelope and the signature, and by
//! `POST /webhooks/{id}/test` against a real receiver.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use tp_app::services::webhook::{Delivery, deliver_once};
use tp_db::repo::webhook::{DeliveryStatus, SigningSecret, WebhookRow};
use tp_domain::ids::{EventId, WebhookId, WorkspaceId};
use tp_mail::egress::{
    EgressGuard, EgressPolicy, HostResolver, Purpose, ResolveFuture, StaticResolver,
};

// ── fixtures ────────────────────────────────────────────────────────────────

/// A resolver whose answer changes between calls: the DNS-rebinding shape.
#[derive(Debug)]
struct ReboundResolver {
    answers: Vec<Vec<IpAddr>>,
    calls: AtomicUsize,
}

impl HostResolver for ReboundResolver {
    fn resolve_host<'a>(&'a self, _host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let index = self.calls.fetch_add(1, Ordering::SeqCst);
            let last = self.answers.len().saturating_sub(1);
            Ok(self.answers[index.min(last)].clone())
        })
    }
}

/// Install the rustls crypto provider once per test process.
///
/// `reqwest::ClientBuilder::build` **panics** without one under the
/// `rustls-no-provider` feature, and the binary installs it as the first
/// statement of `main`. A test binary has no `main` of ours, so it installs its
/// own — otherwise every test that reaches the HTTP client would fail for a
/// reason that has nothing to do with what it is testing.
fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn guard_answering(addresses: &[&str]) -> EgressGuard {
    let parsed: Vec<IpAddr> = addresses.iter().filter_map(|a| a.parse().ok()).collect();
    EgressGuard::new(
        EgressPolicy::default(),
        Arc::new(StaticResolver::new(parsed)),
    )
}

fn endpoint(url: &str) -> WebhookRow {
    let now = Utc::now();
    WebhookRow {
        id: WebhookId::new(),
        workspace_id: WorkspaceId::new(),
        url: url.to_owned(),
        description: None,
        campaign_id: None,
        subscribe_all: true,
        enabled: true,
        max_retries: 8,
        concurrency: 8,
        timeout_ms: 10_000,
        connect_timeout_ms: 5_000,
        custom_headers: serde_json::json!({}),
        auth_header_ciphertext: None,
        auth_header_nonce: None,
        auth_header_key_id: None,
        destination_ciphertext: None,
        destination_nonce: None,
        destination_key_id: None,
        consecutive_failures: 0,
        disabled_at: None,
        disabled_reason: None,
        last_success_at: None,
        last_failure_at: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    }
}

/// Attempt a delivery to `url` with `guard`, and hand back the recorded row.
async fn attempt(guard: &EgressGuard, url: &str) -> tp_app::services::webhook::Attempt {
    install_crypto_provider();
    let row = endpoint(url);
    let secrets = [SigningSecret::new("abcd", "whsec_test")];
    deliver_once(
        guard,
        &Delivery {
            webhook: &row,
            event_id: EventId::new(),
            event_occurred_at: Utc::now(),
            event_type: "reply_received",
            attempt: 1,
            body: r#"{"id":"x"}"#.to_owned(),
            secrets: &secrets,
        },
        Utc::now(),
    )
    .await
}

// ── the threat model, by name ───────────────────────────────────────────────

#[tokio::test]
async fn cloud_metadata_is_refused_and_the_refusal_is_recorded() {
    // design-ops-security.md §11 scenario 3. The single highest-value SSRF
    // target on any cloud host: an IAM credential endpoint that answers to an
    // unauthenticated GET from inside the VPC.
    let guard = guard_answering(&["169.254.169.254"]);
    let recorded = attempt(&guard, "http://169.254.169.254/latest/meta-data/").await;

    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
    assert!(
        recorded.response_status.is_none(),
        "nothing may have been connected to"
    );
    let error = recorded.error.expect("a refusal carries a reason");
    assert_eq!(error["code"], "reserved_range");
    let message = error["message"].as_str().expect("a message");
    assert!(
        message.contains("169.254"),
        "the operator must be told which address refused: {message}"
    );
}

#[tokio::test]
async fn gcp_metadata_by_name_is_refused_too() {
    // `metadata.google.internal` is a public name that resolves to a private
    // address, which is why validating the *string* is useless and validating
    // every resolved answer is the whole design.
    let guard = guard_answering(&["169.254.169.254"]);
    let recorded = attempt(
        &guard,
        "https://metadata.google.internal/computeMetadata/v1/",
    )
    .await;
    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
}

#[tokio::test]
async fn every_reserved_family_is_refused() {
    for address in [
        "127.0.0.1",        // loopback
        "10.1.2.3",         // RFC 1918
        "172.16.0.5",       // RFC 1918
        "192.168.1.10",     // RFC 1918
        "169.254.10.1",     // link-local
        "100.64.0.1",       // carrier-grade NAT
        "224.0.0.1",        // multicast
        "0.0.0.0",          // this host
        "::1",              // IPv6 loopback
        "fe80::1",          // IPv6 link-local
        "fc00::1",          // unique local
        "ff02::1",          // IPv6 multicast
        "::ffff:127.0.0.1", // IPv4-mapped loopback: the classic bypass
    ] {
        let guard = guard_answering(&[address]);
        let recorded = attempt(&guard, "https://receiver.example.com/hook").await;
        assert_eq!(
            recorded.status,
            DeliveryStatus::BlockedSsrf,
            "{address} must be refused"
        );
    }
}

#[tokio::test]
async fn a_hostname_with_one_public_and_one_private_answer_is_refused_whole() {
    // Filtering to the acceptable answers would let an attacker who controls a
    // DNS zone decide which address we connect to on the next attempt.
    let guard = guard_answering(&["93.184.216.34", "10.0.0.5"]);
    let recorded = attempt(&guard, "https://split.example.com/hook").await;
    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
}

#[tokio::test]
async fn dns_rebinding_cannot_beat_the_pin() {
    // design-ops-security.md §11 scenario 5. The name answers public at
    // validation time and private a moment later. The guard resolves once and
    // pins the address into the client, so there is no second lookup to poison —
    // and the second answer here is never consulted.
    let resolver = Arc::new(ReboundResolver {
        answers: vec![
            vec!["10.0.0.7".parse().expect("private")],
            vec!["93.184.216.34".parse().expect("public")],
        ],
        calls: AtomicUsize::new(0),
    });
    let guard = EgressGuard::new(EgressPolicy::default(), resolver.clone());

    let recorded = attempt(&guard, "https://rebind.example.com/hook").await;
    assert_eq!(
        recorded.status,
        DeliveryStatus::BlockedSsrf,
        "the first answer is the one that is validated, and it was private"
    );
    assert_eq!(
        resolver.calls.load(Ordering::SeqCst),
        1,
        "exactly one lookup: a second would be a window for a rebind"
    );
}

#[tokio::test]
async fn a_url_with_credentials_in_its_userinfo_is_refused() {
    // `https://user:pass@internal/` is an authorization-smuggling shape with no
    // legitimate machine-to-machine use.
    let guard = guard_answering(&["93.184.216.34"]);
    let recorded = attempt(&guard, "https://admin:hunter2@receiver.example.com/hook").await;
    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
    let error = recorded.error.expect("a reason");
    assert_eq!(error["code"], "userinfo");
}

#[tokio::test]
async fn a_non_http_scheme_is_refused() {
    let guard = guard_answering(&["93.184.216.34"]);
    for url in [
        "file:///etc/passwd",
        "gopher://receiver.example.com/",
        "ftp://receiver.example.com/",
    ] {
        let recorded = attempt(&guard, url).await;
        assert_eq!(
            recorded.status,
            DeliveryStatus::BlockedSsrf,
            "`{url}` must be refused"
        );
    }
}

#[tokio::test]
async fn a_port_outside_the_webhook_allowlist_is_refused() {
    // Without this, the delivery worker is a port scanner with a workspace UI.
    let guard = guard_answering(&["93.184.216.34"]);
    let recorded = attempt(&guard, "https://receiver.example.com:6379/hook").await;
    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
    assert_eq!(
        recorded.error.expect("a reason")["code"],
        "port",
        "the operator must be told it was the port, not the address"
    );
}

// ── the operator's opt-ins ──────────────────────────────────────────────────

#[tokio::test]
async fn tp_egress_allow_cidrs_admits_exactly_what_it_names() {
    // The graduated control of design-ops-security.md §10.7.6: an operator with
    // an internal receiver allow-lists that range and nothing else.
    let policy = EgressPolicy {
        allow_cidrs: vec!["10.0.0.0/24".parse().expect("a literal CIDR")],
        ..EgressPolicy::default()
    };
    let inside = EgressGuard::new(
        policy.clone(),
        Arc::new(StaticResolver::new(vec![
            "10.0.0.9".parse().expect("an address"),
        ])),
    );
    let outside = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "10.0.1.9".parse().expect("an address"),
        ])),
    );

    // The allowed one gets past the guard and fails at the socket instead,
    // which is the point: the *refusal* is gone, not the network.
    let admitted = attempt(&inside, "https://internal.example.com/hook").await;
    assert_ne!(
        admitted.status,
        DeliveryStatus::BlockedSsrf,
        "an allow-listed range must not be refused by the guard"
    );

    let refused = attempt(&outside, "https://elsewhere.example.com/hook").await;
    assert_eq!(
        refused.status,
        DeliveryStatus::BlockedSsrf,
        "an address one subnet over must still be refused"
    );
}

#[tokio::test]
async fn tp_egress_allow_private_is_a_blanket_and_says_so() {
    let policy = EgressPolicy {
        allow_private: true,
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "10.0.0.9".parse().expect("an address"),
        ])),
    );
    let recorded = attempt(&guard, "https://internal.example.com/hook").await;
    assert_ne!(recorded.status, DeliveryStatus::BlockedSsrf);
}

#[tokio::test]
async fn allow_private_does_not_open_the_cloud_metadata_address_by_accident() {
    // A deliberate carve-out: an operator who allows private ranges for an
    // internal receiver has not asked to expose their instance credentials.
    // `TP_EGRESS_DENY_CIDRS` is how that carve-out is expressed, and it is
    // checked *before* any allow.
    let policy = EgressPolicy {
        allow_private: true,
        deny_cidrs: vec!["169.254.169.254/32".parse().expect("a literal CIDR")],
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "169.254.169.254".parse().expect("an address"),
        ])),
    );
    let recorded = attempt(&guard, "https://metadata.example.com/hook").await;
    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
    assert_eq!(recorded.error.expect("a reason")["code"], "denied_cidr");
}

#[tokio::test]
async fn offline_mode_refuses_and_is_not_reported_as_an_attack() {
    // `TP_OFFLINE_MODE` is an operator decision. Recording it as `blocked_ssrf`
    // would put a false positive in front of whoever watches that metric.
    let policy = EgressPolicy {
        offline_mode: true,
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "93.184.216.34".parse().expect("an address"),
        ])),
    );
    let recorded = attempt(&guard, "https://receiver.example.com/hook").await;
    assert_eq!(recorded.status, DeliveryStatus::ConnectError);
    assert_eq!(recorded.error.expect("a reason")["code"], "offline_mode");
}

// ── the evidence ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_refused_delivery_still_records_what_would_have_been_sent() {
    // An operator debugging "my webhook never fired" needs the request that was
    // about to go out, not a bare "blocked".
    let guard = guard_answering(&["10.0.0.1"]);
    let recorded = attempt(&guard, "https://internal.example.com/hook").await;

    assert_eq!(recorded.status, DeliveryStatus::BlockedSsrf);
    assert_eq!(recorded.request_body, r#"{"id":"x"}"#);
    assert_eq!(recorded.request_body_bytes, 10);
    assert_eq!(recorded.signed_with_hints, vec!["abcd".to_owned()]);
    assert!(recorded.latency_ms >= 0);

    let headers = recorded.request_headers;
    assert_eq!(headers["user-agent"], "Outhey-Webhooks/1.0");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["outhey-event-type"], "reply_received");
    assert!(
        headers["outhey-signature"]
            .as_str()
            .expect("a signature")
            .starts_with("v1="),
        "the signature is recorded so a receiver's complaint can be checked"
    );
    assert!(headers.get("outhey-timestamp").is_some());
    assert!(headers.get("outhey-delivery-id").is_some());
    assert!(headers.get("outhey-event-id").is_some());
}

#[tokio::test]
async fn a_custom_header_rides_along_but_cannot_displace_a_signed_one() {
    let mut row = endpoint("https://internal.example.com/hook");
    row.custom_headers = serde_json::json!({
        "X-Trace": "abc123",
        "Outhey-Signature": "v1=forged",
    });
    let guard = guard_answering(&["10.0.0.1"]);
    let secrets = [SigningSecret::new("abcd", "whsec_test")];
    install_crypto_provider();

    let recorded = deliver_once(
        &guard,
        &Delivery {
            webhook: &row,
            event_id: EventId::new(),
            event_occurred_at: Utc::now(),
            event_type: "email_sent",
            attempt: 1,
            body: "{}".to_owned(),
            secrets: &secrets,
        },
        Utc::now(),
    )
    .await;

    let headers = recorded.request_headers;
    assert_eq!(headers["x-trace"], "abc123");
    // The API refuses a reserved header at write time; this asserts the second
    // line of defence, in case a row was written before that check existed. A
    // forged `Outhey-Signature` would let anyone with write access to the
    // endpoint row make an unsigned delivery look signed.
    let signature = headers["outhey-signature"]
        .as_str()
        .expect("a signature is always present");
    assert_ne!(
        signature, "v1=forged",
        "a stored header must never overwrite the real signature"
    );
    let timestamp: i64 = headers["outhey-timestamp"]
        .as_str()
        .expect("a timestamp")
        .parse()
        .expect("decimal unix seconds");
    assert!(
        tp_app::services::webhook::verify_signature_header(
            signature,
            timestamp,
            "{}",
            &["whsec_test"],
            Utc::now(),
        ),
        "the recorded signature must be the one this delivery actually computed"
    );
}

#[tokio::test]
async fn the_purpose_is_webhook_so_the_policy_table_applies_to_it() {
    // A regression guard on the wiring rather than on the guard: delivering
    // under `Purpose::OperatorConfigured` would silently permit private ranges,
    // because that purpose allows them by default.
    assert!(!Purpose::Webhook.private_allowed_by_default());
    assert_eq!(Purpose::Webhook.schemes(), &["http", "https"]);
    assert_eq!(
        EgressPolicy::default().allowed_ports(Purpose::Webhook),
        Some(&[80_u16, 443][..])
    );
}

#[test]
fn the_sealed_destination_is_bound_to_its_workspace_and_endpoint() {
    use tp_db::crypto::master::Keyring;
    use tp_db::repo::webhook::seal_destination;
    let keyring = Keyring::from_versions([(1, [7_u8; 32].as_slice())]).expect("test key");
    let mut row = endpoint("https://example.test");
    let target = "https://example.test/receive/private-path";
    let sealed = seal_destination(&keyring, row.workspace_id, row.id, target).expect("seal");
    row.destination_ciphertext = Some(sealed.ciphertext);
    row.destination_nonce = Some(sealed.nonce.to_vec());
    row.destination_key_id = Some(sealed.key_id);
    assert_eq!(
        row.open_destination(&keyring).expect("open").as_str(),
        target
    );
    let mut other = row.clone();
    other.workspace_id = WorkspaceId::new();
    assert!(other.open_destination(&keyring).is_err());
    row.id = WebhookId::new();
    assert!(row.open_destination(&keyring).is_err());
}
