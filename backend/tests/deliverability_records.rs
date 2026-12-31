//! Real DNS records, judged end to end.
//!
//! The unit tests inside `tp_domain::deliverability` cover each parser in
//! isolation. This file exercises the whole verdict path — parse, expand,
//! evaluate, finding — against record strings shaped like the ones real domains
//! publish, because that is the seam where a checker is either useful or
//! quietly wrong.
//!
//! The SPF lookup-accounting tests are the ones that matter most: the 10-term
//! limit is the single most common real-world SPF failure, exceeding it is a
//! `permerror` at every receiver, and a `permerror` means the mail is
//! unauthenticated — which under Gmail's bulk-sender rules is a rate-limit or
//! block condition. `research-deliverability.md` §1.2.4.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_domain::deliverability::dkim::{
    DkimObservation, DkimRecord, KeyInspection, inspect_key, reassemble,
};
use tp_domain::deliverability::dmarc::{
    DmarcPolicy, DmarcRecord, NameExistence, PolicySource, StaticDmarcZone, walk,
};
use tp_domain::deliverability::findings::{FindingCode, Severity, overall_severity};
use tp_domain::deliverability::mta_sts::{StsMode, StsPolicy, check_mx_coverage};
use tp_domain::deliverability::spf::{
    MAX_DNS_TERMS, MAX_VOID_LOOKUPS, PermErrorKind, RecordSelection, SpfRecord, StaticZone, expand,
    select_record,
};

/// The Google + a third-party stack most operators actually publish, with the
/// real nesting: `_spf.google.com` costs four DNS terms all by itself.
fn provider_zone() -> StaticZone {
    StaticZone::new()
        .with(
            "_spf.google.com",
            &[
                "v=spf1 include:_netblocks.google.com include:_netblocks2.google.com \
                 include:_netblocks3.google.com ~all",
            ],
        )
        .with(
            "_netblocks.google.com",
            &["v=spf1 ip4:35.190.247.0/24 ip4:64.233.160.0/19 ~all"],
        )
        .with(
            "_netblocks2.google.com",
            &["v=spf1 ip6:2001:4860:4000::/36 ip6:2404:6800:4000::/36 ~all"],
        )
        .with("_netblocks3.google.com", &["v=spf1 ip4:172.217.0.0/19 ~all"])
        .with("sendgrid.net", &["v=spf1 ip4:167.89.0.0/17 ~all"])
        .with("spf.protection.outlook.com", &["v=spf1 ip4:40.92.0.0/15 -all"])
        .with(
            "helpdesk.example",
            &["v=spf1 include:h1.example include:h2.example include:h3.example include:h4.example ~all"],
        )
        .with("h1.example", &["v=spf1 ip4:203.0.113.1 ~all"])
        .with("h2.example", &["v=spf1 ip4:203.0.113.2 ~all"])
        .with("h3.example", &["v=spf1 ip4:203.0.113.3 ~all"])
        .with("h4.example", &["v=spf1 ip4:203.0.113.4 ~all"])
        .with("crm.example", &["v=spf1 ip4:198.51.100.0/24 ~all"])
        .with("invoices.example", &["v=spf1 ip4:198.51.100.10 ~all"])
}

// ── SPF ─────────────────────────────────────────────────────────────────────

#[test]
fn a_typical_workspace_record_expands_and_attributes_its_cost() {
    let report = expand(
        "example.com",
        "v=spf1 include:_spf.google.com include:sendgrid.net ~all",
        &provider_zone(),
    )
    .expect("this record is within budget");

    assert_eq!(
        report.terms_used, 5,
        "1 + 3 nested for Google, 1 for SendGrid"
    );
    assert_eq!(report.headroom(), 5);
    assert_eq!(report.void_lookups, 0);

    // The affordance the expansion exists for: which include costs what.
    let by_cost = report.includes_by_cost();
    assert_eq!(by_cost[0], ("_spf.google.com".to_owned(), 4));
    assert_eq!(by_cost[1], ("sendgrid.net".to_owned(), 1));

    assert_eq!(
        report.findings.iter().map(|f| f.code).collect::<Vec<_>>(),
        vec![FindingCode::SpfPass]
    );
}

/// RFC 7208 §4.6.4, both sides of the boundary. This is the specific capability
/// the marketing page claims, so it gets an explicit pass/fail pair.
#[test]
fn the_tenth_dns_term_passes_and_the_eleventh_is_a_permerror() {
    let zone = provider_zone();

    // 1 (google) + 3 nested + 1 (helpdesk) + 4 nested + 1 (crm) = 10.
    let at_the_limit = "v=spf1 include:_spf.google.com include:helpdesk.example \
                        include:crm.example ~all";
    let report = expand("example.com", at_the_limit, &zone).expect("ten terms is legal");
    assert_eq!(report.terms_used, MAX_DNS_TERMS);
    assert_eq!(report.headroom(), 0);

    // One more vendor — the ordinary way this happens — and SPF is broken.
    let over_the_limit = "v=spf1 include:_spf.google.com include:helpdesk.example \
                          include:crm.example include:invoices.example ~all";
    let error =
        expand("example.com", over_the_limit, &zone).expect_err("eleven terms is a permerror");
    assert_eq!(error.kind, PermErrorKind::LookupLimitExceeded);
    assert_eq!(error.to_finding().code, FindingCode::SpfLookupLimitExceeded);
    assert!(
        error.to_finding().severity == Severity::Fail && error.to_finding().blocks_readiness(),
        "an SPF permerror must hold the domain out of campaign sending"
    );
}

#[test]
fn the_operator_is_warned_before_the_limit_rather_than_after() {
    // 1 + 3 + 1 + 4 = 9 terms: still valid, one vendor from broken.
    let report = expand(
        "example.com",
        "v=spf1 include:_spf.google.com include:helpdesk.example ~all",
        &provider_zone(),
    )
    .expect("nine terms is legal");
    assert_eq!(report.terms_used, 9);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == FindingCode::SpfLookupLimitNear)
    );
    assert_eq!(overall_severity(&report.findings), Severity::Warn);
}

#[test]
fn the_void_lookup_limit_is_two() {
    let zone = provider_zone();

    // Two includes pointing at names that no longer exist: legal, and reported.
    let two_voids = "v=spf1 include:gone1.example include:gone2.example \
                     include:sendgrid.net ~all";
    let report = expand("example.com", two_voids, &zone).expect("two voids is legal");
    assert_eq!(report.void_lookups, MAX_VOID_LOOKUPS);
    assert_eq!(report.terms_used, 3);

    let three_voids =
        "v=spf1 include:gone1.example include:gone2.example include:gone3.example ~all";
    let error = expand("example.com", three_voids, &zone).expect_err("three voids is a permerror");
    assert_eq!(error.kind, PermErrorKind::VoidLimitExceeded);
    assert_eq!(error.to_finding().code, FindingCode::SpfVoidLimitExceeded);
}

#[test]
fn spf_record_table() {
    // (record, parses)
    let cases: &[(&str, bool)] = &[
        ("v=spf1 -all", true),
        ("v=spf1 include:_spf.google.com ~all", true),
        ("v=spf1 a mx ptr -all", true),
        ("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all", true),
        ("v=spf1 ip6:2001:4860:4000::/36 ~all", true),
        ("v=spf1 exists:%{i}._spf.example.com -all", true),
        ("v=spf1 redirect=_spf.example.com", true),
        ("v=spf1 mx:example.com/24//64 -all", true),
        ("v=spf1 include:a.example exp=why.example -all", true),
        // permerrors
        ("v=spf1 include: -all", false),
        ("v=spf1 nonsense:example.com -all", false),
        ("v=spf1 ip4:192.0.2.0/99 -all", false),
        ("v=spf1 exists:%{q}.example.com", false),
        ("not an spf record at all", false),
    ];
    for (record, should_parse) in cases {
        assert_eq!(
            SpfRecord::parse(record).is_ok(),
            *should_parse,
            "`{record}`"
        );
    }
}

#[test]
fn plus_all_and_ptr_are_reported_from_the_record_alone() {
    let record = SpfRecord::parse("v=spf1 ptr +all").expect("it parses; it is just wrong");
    let codes: Vec<FindingCode> = record.static_findings().iter().map(|f| f.code).collect();
    assert!(codes.contains(&FindingCode::SpfPlusAll));
    assert!(codes.contains(&FindingCode::SpfPtrMechanism));
}

#[test]
fn two_spf_records_at_one_name_are_distinguished_from_none() {
    let apex = vec![
        "google-site-verification=abcdefg".to_owned(),
        "MS=ms12345678".to_owned(),
        "v=spf1 include:_spf.google.com ~all".to_owned(),
    ];
    assert!(matches!(select_record(&apex), RecordSelection::One(_)));

    let doubled = vec![
        "v=spf1 include:_spf.google.com ~all".to_owned(),
        "v=spf1 include:sendgrid.net ~all".to_owned(),
    ];
    assert_eq!(select_record(&doubled), RecordSelection::Several(2));

    let none = vec!["MS=ms12345678".to_owned()];
    assert_eq!(select_record(&none), RecordSelection::None);
}

// ── DKIM ────────────────────────────────────────────────────────────────────

/// A real 1024-bit key, published as one string.
const RSA_1024: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDdlatRjRjogo3WojgGHFHYLugd\
UWAY9iR3fy4arWNA1KoS8kVw33cJibXr8bvwUAUparCwlvdbH6dvEOfou0/gCFQs\
HUfQrSDv+MuSUMAe8jzKE4qW+jK+xQU9a03GUnKHkkle+Q0pX/g6jXZ7r1/xAK5D\
o2kQ+X5xK9cipRgEKwIDAQAB";

#[test]
fn a_multi_string_txt_answer_is_rejoined_before_parsing() {
    // What a resolver returns for a long DKIM record: several 255-octet
    // character-strings, concatenated with no separator (RFC 1035 §3.3.14).
    let strings = vec![
        "v=DKIM1; k=rsa; h=sha256; ".to_owned(),
        format!("p={}", &RSA_1024[..100]),
        RSA_1024[100..].to_owned(),
    ];
    let record = DkimRecord::parse(&reassemble(&strings)).expect("the rejoined record parses");
    assert_eq!(inspect_key(&record), KeyInspection::Rsa { bits: 1024 });
}

#[test]
fn a_key_cut_at_the_character_string_boundary_reports_truncation() {
    let truncated: String = RSA_1024.chars().take(180).collect();
    let strings = vec![format!("v=DKIM1; k=rsa; p={truncated}")];

    let report = tp_domain::deliverability::dkim::evaluate(&DkimObservation {
        selector: Some("tp202608"),
        domain: "example.com",
        txt_strings: &strings,
        observed_signing_domain: None,
        observed_any_signature: None,
    });

    let finding = report
        .findings
        .iter()
        .find(|finding| finding.code == FindingCode::DkimKeyTruncated)
        .expect("a truncated key is reported as truncated, not as 'invalid key'");
    assert!(
        finding
            .detail
            .as_ref()
            .is_some_and(|detail| detail.contains("255")),
        "the operator must be pointed at the DNS provider's character-string limit"
    );
}

#[test]
fn the_google_default_selector_looks_healthy_and_can_never_align() {
    let strings = vec![format!("v=DKIM1; k=rsa; h=sha256; p={RSA_1024}")];
    let report = tp_domain::deliverability::dkim::evaluate(&DkimObservation {
        selector: Some("google"),
        domain: "example.com",
        txt_strings: &strings,
        // Google signs with the per-tenant default when DKIM was never enabled
        // for the custom domain. The signature verifies; DMARC still fails.
        observed_signing_domain: Some("example-com.20230601.gappssmtp.com"),
        observed_any_signature: Some(true),
    });
    let codes: Vec<FindingCode> = report.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&FindingCode::DkimGoogleDefaultSelector));
    assert!(
        report
            .findings
            .iter()
            .any(tp_domain::deliverability::findings::Finding::blocks_readiness)
    );
}

#[test]
fn an_empty_p_tag_is_revocation_not_absence() {
    let revoked = DkimRecord::parse("v=DKIM1; k=rsa; p=").expect("it parses");
    assert!(revoked.is_revoked());
    assert_eq!(inspect_key(&revoked), KeyInspection::Revoked);

    let absent = DkimRecord::parse("v=DKIM1; k=rsa").expect("it parses");
    assert!(!absent.is_revoked());
    assert_eq!(inspect_key(&absent), KeyInspection::Absent);
}

// ── DMARC ───────────────────────────────────────────────────────────────────

#[test]
fn dmarc_record_table() {
    let cases: &[(&str, bool)] = &[
        ("v=DMARC1; p=none; rua=mailto:dmarc@example.com", true),
        (
            "v=DMARC1; p=quarantine; sp=reject; np=reject; adkim=s; aspf=s",
            true,
        ),
        ("v=DMARC1; p=reject; fo=1; t=y", true),
        ("v=DMARC1; p=none; pct=25", true),
        ("v=DMARC1; p=none; ri=86400; rf=afrf", true),
        ("v=DMARC1; p=sometimes", false),
        ("p=reject; v=DMARC1", false),
        ("v=DMARC2; p=reject", false),
    ];
    for (record, should_parse) in cases {
        assert_eq!(
            DmarcRecord::parse(record).is_ok(),
            *should_parse,
            "`{record}`"
        );
    }
}

#[test]
fn the_tree_walk_inherits_a_subdomain_policy_from_the_organizational_domain() {
    let zone = StaticDmarcZone::new().with(
        "example.com",
        "v=DMARC1; p=reject; sp=quarantine; np=reject; rua=mailto:dmarc@example.com",
    );

    let exact = walk("example.com", NameExistence::Exists, &zone);
    assert_eq!(exact.source, PolicySource::Exact);
    assert_eq!(exact.policy, Some(DmarcPolicy::Reject));

    let subdomain = walk("mail.example.com", NameExistence::Exists, &zone);
    assert_eq!(subdomain.source, PolicySource::SubdomainPolicy);
    assert_eq!(subdomain.policy, Some(DmarcPolicy::Quarantine));
    assert_eq!(subdomain.record_domain.as_deref(), Some("example.com"));

    let never_existed = walk("typo.example.com", NameExistence::DoesNotExist, &zone);
    assert_eq!(
        never_existed.source,
        PolicySource::NonExistentSubdomainPolicy
    );
    assert_eq!(never_existed.policy, Some(DmarcPolicy::Reject));
}

#[test]
fn a_domain_with_no_dmarc_anywhere_reports_missing_within_the_query_budget() {
    let result = walk(
        "a.b.c.d.e.example.com",
        NameExistence::Unknown,
        &StaticDmarcZone::new(),
    );
    assert_eq!(result.source, PolicySource::NoRecord);
    assert!(
        result.queries_used <= 8,
        "RFC 9989 §4.10 caps the walk at 8"
    );
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.code == FindingCode::DmarcMissing)
    );
}

#[test]
fn a_monitoring_only_record_warns_without_blocking() {
    let zone = StaticDmarcZone::new().with(
        "example.com",
        "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
    );
    let result = walk("example.com", NameExistence::Exists, &zone);
    let codes: Vec<FindingCode> = result.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&FindingCode::DmarcPolicyNone));
    assert!(codes.contains(&FindingCode::DmarcNoNpTag));
    assert!(
        result
            .findings
            .iter()
            .all(|finding| !finding.blocks_readiness()),
        "p=none satisfies the bulk-sender minimum; it must not stop sending"
    );
}

// ── MTA-STS ─────────────────────────────────────────────────────────────────

#[test]
fn an_enforce_policy_that_omits_a_live_mx_is_the_highest_severity_finding() {
    let policy = StsPolicy::parse(
        "version: STSv1\nmode: enforce\nmx: mail.example.com\nmx: *.example.net\nmax_age: 604800\n",
    )
    .expect("a real policy file");
    assert_eq!(policy.mode, StsMode::Enforce);

    let live_mx = vec![
        "mail.example.com".to_owned(),
        "mx1.example.net".to_owned(),
        // The one that will silently stop receiving mail.
        "legacy-mx.example.org".to_owned(),
    ];
    let findings = check_mx_coverage(&policy, &live_mx);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, FindingCode::MtaStsPolicyMissingLiveMx);
    assert_eq!(findings[0].severity, Severity::Fail);
    assert!(findings[0].blocks_readiness());
    assert!(
        findings[0]
            .detail
            .as_ref()
            .is_some_and(|detail| detail.contains("legacy-mx.example.org"))
    );
}

#[test]
fn a_wildcard_covers_one_label_and_no_more() {
    let policy =
        StsPolicy::parse("version: STSv1\nmode: enforce\nmx: *.example.net\nmax_age: 86400\n")
            .expect("a policy");
    assert!(policy.covers("mx1.example.net"));
    assert!(!policy.covers("example.net"));
    assert!(
        !policy.covers("a.mx1.example.net"),
        "RFC 6125 §6.4.3: a wildcard matches exactly one label"
    );
}
