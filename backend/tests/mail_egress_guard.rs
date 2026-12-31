//! The SSRF guard: every blocked range, and the DNS-rebinding case.
//!
//! design-ops-security.md §10.7 is the specification these tests encode.
//! §11 lists "member sets a mailbox IMAP host to `169.254.169.254` to read
//! cloud instance credentials" and "DNS rebinding: hostname resolves public at
//! validation, private at connect" as scenarios 3 and 5 of the threat model,
//! and both appear below by name.
//!
//! Nothing here touches the network. The resolver is a fixture, and the one
//! test that opens a socket opens it against a listener this process owns.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tp_mail::MailError;
use tp_mail::egress::{
    DenialReason, EgressGuard, EgressPolicy, HostResolver, Purpose, ResolveFuture, StaticResolver,
};

// ─── fixtures ───────────────────────────────────────────────────────────────

/// A resolver whose answer changes between calls.
///
/// This is the whole DNS-rebinding shape: the first lookup — the one a naive
/// implementation validates — returns a public address, and the second — the
/// one the connector would perform — returns a private one.
#[derive(Debug)]
struct ReboundResolver {
    answers: Vec<Vec<IpAddr>>,
    calls: AtomicUsize,
}

impl ReboundResolver {
    fn new(answers: Vec<Vec<&str>>) -> Self {
        Self {
            answers: answers
                .into_iter()
                .map(|set| set.iter().filter_map(|a| a.parse().ok()).collect())
                .collect(),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HostResolver for ReboundResolver {
    fn resolve_host<'a>(&'a self, _host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let index = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .answers
                .get(index)
                .or_else(|| self.answers.last())
                .cloned()
                .unwrap_or_default())
        })
    }
}

fn guard_answering(addrs: &[&str]) -> EgressGuard {
    let resolver = StaticResolver::new(addrs.iter().filter_map(|a| a.parse().ok()).collect());
    EgressGuard::new(EgressPolicy::default(), Arc::new(resolver))
}

fn denial(error: MailError) -> DenialReason {
    match error {
        MailError::Egress(denial) => denial.reason,
        other => panic!("expected an egress denial, got {other:?}"),
    }
}

// ─── the built-in denylist ──────────────────────────────────────────────────

/// Every IPv4 range design-ops-security.md §10.7.2 names, with the reason an
/// operator should see.
const BLOCKED_V4: &[(&str, &str)] = &[
    ("0.0.0.0", "this network"),
    ("0.1.2.3", "this network"),
    ("10.0.0.1", "private"),
    ("10.255.255.254", "private"),
    ("100.64.0.1", "CGNAT"),
    ("127.0.0.1", "loopback"),
    ("127.1.2.3", "loopback"),
    ("169.254.1.1", "link-local"),
    ("169.254.169.254", "cloud metadata"),
    ("169.254.170.2", "ECS metadata"),
    ("172.16.0.1", "private"),
    ("172.31.255.254", "private"),
    ("192.0.0.1", "IETF protocol assignments"),
    ("192.0.2.1", "TEST-NET-1"),
    ("192.88.99.1", "6to4 relay anycast"),
    ("192.168.1.1", "private"),
    ("198.18.0.1", "benchmarking"),
    ("198.51.100.1", "TEST-NET-2"),
    ("203.0.113.1", "TEST-NET-3"),
    ("224.0.0.1", "multicast"),
    ("239.255.255.250", "multicast (SSDP)"),
    ("240.0.0.1", "reserved"),
    ("255.255.255.255", "broadcast"),
];

/// Every IPv6 range, including the four that embed an IPv4 address.
const BLOCKED_V6: &[(&str, &str)] = &[
    ("::", "unspecified"),
    ("::1", "loopback"),
    ("::ffff:127.0.0.1", "IPv4-mapped loopback"),
    ("::ffff:169.254.169.254", "IPv4-mapped cloud metadata"),
    ("::ffff:10.0.0.1", "IPv4-mapped private"),
    ("::127.0.0.1", "IPv4-compatible loopback"),
    ("64:ff9b::7f00:1", "NAT64 loopback"),
    ("64:ff9b::a9fe:a9fe", "NAT64 cloud metadata"),
    ("64:ff9b:1::1", "local-use NAT64"),
    ("100::1", "discard-only"),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "Teredo"),
    ("2001:20::1", "ORCHIDv2"),
    ("2001:db8::1", "documentation"),
    ("2002:7f00:1::", "6to4 loopback"),
    ("2002:a9fe:a9fe::", "6to4 cloud metadata"),
    ("fc00::1", "unique local"),
    ("fd00:ec2::254", "EC2 IMDSv6"),
    ("fe80::1", "link-local"),
    ("ff02::1", "multicast"),
];

#[tokio::test]
async fn every_blocked_ipv4_range_is_refused() {
    for (address, description) in BLOCKED_V4 {
        let guard = guard_answering(&[address]);
        let error = guard
            .resolve(Purpose::Webhook, "attacker.example", 443)
            .await
            .unwrap_err();
        assert!(
            matches!(error, MailError::Egress(_)),
            "{address} ({description}) was not refused: {error:?}"
        );
    }
}

#[tokio::test]
async fn every_blocked_ipv6_range_is_refused() {
    for (address, description) in BLOCKED_V6 {
        let guard = guard_answering(&[address]);
        let error = guard
            .resolve(Purpose::Webhook, "attacker.example", 443)
            .await
            .unwrap_err();
        assert!(
            matches!(error, MailError::Egress(_)),
            "{address} ({description}) was not refused: {error:?}"
        );
    }
}

#[tokio::test]
async fn the_cloud_metadata_endpoint_reports_itself_by_name() {
    let guard = guard_answering(&["169.254.169.254"]);
    let error = guard
        .resolve(Purpose::MailboxMail, "imap.attacker.example", 993)
        .await
        .unwrap_err();
    match denial(error) {
        DenialReason::Reserved(reason) => assert!(
            reason.contains("metadata"),
            "an operator reading the audit entry should see what was reached for, got `{reason}`"
        ),
        other => panic!("expected a reserved-range denial, got {other:?}"),
    }
}

#[tokio::test]
async fn public_addresses_are_allowed() {
    for address in [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "2606:4700:4700::1111",
    ] {
        let guard = guard_answering(&[address]);
        guard
            .resolve(Purpose::Webhook, "example.com", 443)
            .await
            .unwrap_or_else(|err| panic!("{address} should be reachable, got {err:?}"));
    }
}

// ─── DNS rebinding ──────────────────────────────────────────────────────────

#[tokio::test]
async fn resolution_happens_once_and_the_address_is_pinned() {
    // Threat model scenario 5: the zone answers public at validation time and
    // private a moment later. The defence is that there is no second lookup —
    // `resolve` returns the addresses and `connect` dials those, not the name.
    let resolver = Arc::new(ReboundResolver::new(vec![
        vec!["93.184.216.34"],
        vec!["169.254.169.254"],
    ]));
    let guard = EgressGuard::new(
        EgressPolicy::default(),
        Arc::clone(&resolver) as Arc<dyn HostResolver>,
    );

    let target = guard
        .resolve(Purpose::Webhook, "rebind.example", 443)
        .await
        .expect("the first answer is public and must be accepted");

    assert_eq!(
        resolver.calls(),
        1,
        "one lookup per connect: a second one is the hole rebinding goes through"
    );
    assert_eq!(
        target.addrs.len(),
        1,
        "exactly the validated address is carried forward"
    );
    assert_eq!(
        target
            .primary()
            .map(|addr| addr.ip().to_string())
            .as_deref(),
        Some("93.184.216.34"),
        "the pinned address must be the one that was validated"
    );
    assert_eq!(target.host, "rebind.example", "the name survives for SNI");
}

#[tokio::test]
async fn a_rebinding_zone_is_caught_on_the_next_attempt() {
    // And on the retry — which is when a rebinding attack actually lands, since
    // the attacker cannot control which of our attempts is which — the private
    // answer is refused like any other.
    let resolver = Arc::new(ReboundResolver::new(vec![
        vec!["93.184.216.34"],
        vec!["169.254.169.254"],
    ]));
    let guard = EgressGuard::new(
        EgressPolicy::default(),
        Arc::clone(&resolver) as Arc<dyn HostResolver>,
    );

    guard
        .resolve(Purpose::Webhook, "rebind.example", 443)
        .await
        .expect("first attempt");
    let error = guard
        .resolve(Purpose::Webhook, "rebind.example", 443)
        .await
        .unwrap_err();
    assert!(matches!(error, MailError::Egress(_)), "{error:?}");
}

#[tokio::test]
async fn one_private_answer_sinks_the_whole_hostname() {
    // The "one public A record plus one private A record" trick: filtering to
    // the allowed addresses would let the attacker pick which one we retry to.
    let guard = guard_answering(&["93.184.216.34", "127.0.0.1"]);
    let error = guard
        .resolve(Purpose::Webhook, "split.example", 443)
        .await
        .unwrap_err();
    assert!(matches!(error, MailError::Egress(_)), "{error:?}");
}

#[tokio::test]
async fn the_connected_peer_is_re_checked_against_the_pin() {
    // The post-connect half of the rebinding defence. A real socket, to a
    // listener this process owns, so the assertion is about the guard's
    // behaviour and not about a mock.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });

    let policy = EgressPolicy {
        allow_ports_mail: vec![addr.port()],
        ..EgressPolicy::permissive_loopback()
    };
    let guard = EgressGuard::new(policy, Arc::new(StaticResolver::loopback()));

    let connected = guard
        .connect(Purpose::MailboxMail, "127.0.0.1", addr.port())
        .await
        .expect("an allow-listed loopback connect");
    assert_eq!(
        connected.peer, addr,
        "the guard reports the peer it read back from the socket, not the one it hoped for"
    );
    assert_eq!(connected.host, "127.0.0.1");
}

// ─── policy controls ────────────────────────────────────────────────────────

#[tokio::test]
async fn the_internal_mail_server_case_works_with_an_allow_cidr() {
    // design-ops-security.md §10.7.6: the graduated control. A blanket denial
    // would break real users; `TP_EGRESS_ALLOW_PRIVATE` is too coarse.
    let policy = EgressPolicy {
        allow_cidrs: vec!["10.20.0.0/24".parse().expect("cidr")],
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec!["10.20.0.5".parse().expect("ip")])),
    );
    guard
        .resolve(Purpose::MailboxMail, "mail.internal", 993)
        .await
        .expect("exactly the allow-listed network must be reachable");
}

#[tokio::test]
async fn an_allow_cidr_does_not_leak_to_its_neighbours() {
    let policy = EgressPolicy {
        allow_cidrs: vec!["10.20.0.0/24".parse().expect("cidr")],
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec!["10.20.1.5".parse().expect("ip")])),
    );
    let error = guard
        .resolve(Purpose::MailboxMail, "other.internal", 993)
        .await
        .unwrap_err();
    assert!(matches!(error, MailError::Egress(_)), "{error:?}");
}

#[tokio::test]
async fn an_explicit_deny_beats_allow_private() {
    let policy = EgressPolicy {
        allow_private: true,
        deny_cidrs: vec!["169.254.0.0/16".parse().expect("cidr")],
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "169.254.169.254".parse().expect("ip"),
        ])),
    );
    let error = guard
        .resolve(Purpose::MailboxMail, "metadata.internal", 993)
        .await
        .unwrap_err();
    assert!(
        matches!(denial(error), DenialReason::DeniedCidr(_)),
        "an operator who turned on allow_private must still be able to carve out metadata"
    );
}

#[tokio::test]
async fn allow_private_does_not_survive_an_ipv4_in_ipv6_wrapper_when_denied() {
    // `::ffff:169.254.169.254` must be caught by a deny rule written against
    // the IPv4 form — which is how an operator would naturally write it.
    let policy = EgressPolicy {
        allow_private: true,
        deny_cidrs: vec!["169.254.169.254/32".parse().expect("cidr")],
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec![
            "::ffff:169.254.169.254".parse().expect("ip"),
        ])),
    );
    let error = guard
        .resolve(Purpose::MailboxMail, "wrapped.internal", 993)
        .await
        .unwrap_err();
    assert!(matches!(denial(error), DenialReason::DeniedCidr(_)));
}

#[tokio::test]
async fn offline_mode_refuses_every_purpose() {
    let policy = EgressPolicy {
        offline_mode: true,
        allow_private: true,
        ..EgressPolicy::default()
    };
    let guard = EgressGuard::new(
        policy,
        Arc::new(StaticResolver::new(vec!["8.8.8.8".parse().expect("ip")])),
    );
    for purpose in [
        Purpose::MailboxMail,
        Purpose::Webhook,
        Purpose::OperatorConfigured,
        Purpose::OAuthToken,
    ] {
        let error = guard
            .resolve(purpose, "example.com", 443)
            .await
            .unwrap_err();
        assert_eq!(
            denial(error),
            DenialReason::Offline,
            "TP_OFFLINE_MODE must fail closed for {purpose}"
        );
    }
}

#[tokio::test]
async fn the_mail_connector_is_not_a_port_scanner() {
    let guard = guard_answering(&["93.184.216.34"]);
    for port in [22u16, 80, 3306, 5432, 6379, 8080, 9200, 11211] {
        let error = guard
            .resolve(Purpose::MailboxMail, "example.com", port)
            .await
            .unwrap_err();
        assert!(
            matches!(denial(error), DenialReason::Port(_)),
            "port {port} must not be reachable through the mailbox connector"
        );
    }
    for port in [25u16, 143, 465, 587, 993, 2525] {
        guard
            .resolve(Purpose::MailboxMail, "example.com", port)
            .await
            .unwrap_or_else(|err| panic!("port {port} is a mail port: {err:?}"));
    }
}

#[test]
fn url_shapes_that_smuggle_a_second_destination_are_refused() {
    let guard = guard_answering(&["93.184.216.34"]);
    for raw in [
        "https://user:password@internal.example/hook",
        "http://user@internal.example/hook",
        "file:///etc/passwd",
        "gopher://internal.example:70/",
        "ftp://internal.example/",
    ] {
        let url: url::Url = raw.parse().expect("parse");
        assert!(
            guard.check_url(Purpose::Webhook, &url).is_err(),
            "`{raw}` should not be a valid webhook destination"
        );
    }
    let good: url::Url = "https://hooks.example.com/services/abc"
        .parse()
        .expect("parse");
    guard
        .check_url(Purpose::Webhook, &good)
        .expect("a plain https webhook");
}

#[test]
fn hostnames_carrying_a_path_or_userinfo_are_refused() {
    for raw in [
        "evil.example/../internal",
        "user@internal.example",
        "internal.example\\evil",
        "internal example",
        "",
    ] {
        assert!(
            tp_mail::egress::normalize_host(raw).is_none(),
            "`{raw}` must not normalise to a host"
        );
    }
    assert_eq!(
        tp_mail::egress::normalize_host("IMAP.Example.COM."),
        Some("imap.example.com".to_owned()),
        "a trailing dot and case must not create a second allow-list identity"
    );
}
