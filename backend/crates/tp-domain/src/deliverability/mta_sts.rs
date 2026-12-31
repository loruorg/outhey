//! MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) parsing.
//!
//! These protect *inbound* mail, which matters here for two reasons: the
//! operator's reply-receiving domain should have them, and a checker that
//! reports them is a straightforward difference from tools that stop at
//! SPF/DKIM/DMARC.
//!
//! # The one finding that loses mail
//!
//! A policy in `mode: enforce` that omits a host currently in the domain's MX
//! `RRset` makes every compliant sender refuse to deliver to that host. Nothing
//! bounces visibly at the operator; mail simply stops arriving from senders who
//! honour the policy, and the cached `max_age` keeps it stopped for as long as
//! a week. [`FindingCode::MtaStsPolicyMissingLiveMx`] is therefore an error,
//! never a warning, and [`check_mx_coverage`] is the function that produces it.
//!
//! # Wildcards match one label
//!
//! `mx: *.example.net` matches `mail.example.net` and **not**
//! `a.mail.example.net`, per RFC 8461 §3.2 and the RFC 6125 DNS-ID rules it
//! cites. Getting that wrong in the permissive direction is how a checker
//! reports coverage that senders will not agree with.

use crate::deliverability::findings::{Finding, FindingCode};

/// Longest `max_age` RFC 8461 §3.2 permits, in seconds. `[RFC]`
pub const MAX_AGE_CEILING: u64 = 31_557_600;

/// `max_age` to recommend during rollout. `[PRODUCT]`
///
/// One day. A wrong policy cached for a week is very hard to undo, because the
/// caching is happening in senders you do not control.
pub const RECOMMENDED_MAX_AGE_ROLLOUT: u64 = 86_400;

/// `max_age` to recommend in steady state. `[PRODUCT]` One week.
pub const RECOMMENDED_MAX_AGE_STEADY: u64 = 604_800;

/// The longest permitted `id` in the TXT record. RFC 8461 §3.1. `[RFC]`
pub const MAX_POLICY_ID_LENGTH: usize = 32;

/// The path the policy is served from. RFC 8461 §3.2. `[RFC]`
pub const POLICY_PATH: &str = "/.well-known/mta-sts.txt";

/// The host the policy is served from, for a domain.
#[must_use]
pub fn policy_host(domain: &str) -> String {
    format!("mta-sts.{}", domain.trim_matches('.').to_ascii_lowercase())
}

/// The full URL of a domain's policy.
#[must_use]
pub fn policy_url(domain: &str) -> String {
    format!("https://{}{POLICY_PATH}", policy_host(domain))
}

/// The name of the TXT record announcing a policy.
#[must_use]
pub fn txt_record_name(domain: &str) -> String {
    format!("_mta-sts.{}", domain.trim_matches('.').to_ascii_lowercase())
}

// ── The TXT record ──────────────────────────────────────────────────────────

/// Why an `_mta-sts` TXT record did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StsTxtError {
    /// `v=STSv1` is required, first.
    #[error("an MTA-STS TXT record must begin with v=STSv1")]
    VersionMissingOrNotFirst,
    /// `id=` is required.
    #[error("the record has no id= tag")]
    IdMissing,
    /// `id=` must be 1–32 alphanumeric characters.
    #[error("`id={0}` must be 1-32 alphanumeric characters")]
    IdInvalid(String),
}

/// A parsed `_mta-sts.<domain>` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsTxtRecord {
    /// The record verbatim.
    pub raw: String,
    /// The policy id. Changing it is the **only** signal to senders that the
    /// policy changed; a policy edited without bumping `id` is not seen.
    pub id: String,
}

impl StsTxtRecord {
    /// Parse a record.
    pub fn parse(raw: &str) -> Result<Self, StsTxtError> {
        let trimmed = raw.trim();
        let mut tags = trimmed.split(';').filter_map(|segment| {
            let segment = segment.trim();
            (!segment.is_empty()).then(|| {
                segment.split_once('=').map_or_else(
                    || (segment.to_ascii_lowercase(), String::new()),
                    |(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()),
                )
            })
        });

        match tags.next() {
            Some((name, value)) if name == "v" && value.eq_ignore_ascii_case("STSv1") => {}
            _ => return Err(StsTxtError::VersionMissingOrNotFirst),
        }

        let id = tags
            .find(|(name, _)| name == "id")
            .map(|(_, value)| value)
            .ok_or(StsTxtError::IdMissing)?;

        if id.is_empty()
            || id.len() > MAX_POLICY_ID_LENGTH
            || !id.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(StsTxtError::IdInvalid(id));
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            id,
        })
    }
}

// ── The policy file ─────────────────────────────────────────────────────────

/// What a policy asks senders to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsMode {
    /// Refuse to deliver when the policy is not satisfied.
    Enforce,
    /// Deliver anyway, and report via TLS-RPT. The correct first step.
    Testing,
    /// The policy is inert; used to retire one gracefully.
    None,
}

impl StsMode {
    /// The value as published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Testing => "testing",
            Self::None => "none",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "enforce" => Some(Self::Enforce),
            "testing" => Some(Self::Testing),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Why a policy file did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StsPolicyError {
    /// `version: STSv1` is required and must appear once.
    #[error("the policy must declare `version: STSv1` exactly once")]
    Version,
    /// `mode:` is required and must appear once.
    #[error("the policy must declare `mode:` exactly once")]
    Mode,
    /// `mode:` carried something other than enforce/testing/none.
    #[error("`mode: {0}` is not enforce, testing or none")]
    ModeValue(String),
    /// `max_age:` is required and must be in range.
    #[error("`max_age` must be an integer from 0 to {MAX_AGE_CEILING}")]
    MaxAge,
    /// At least one `mx:` is required unless `mode: none`.
    #[error("a policy that is not `mode: none` must list at least one mx")]
    NoMx,
    /// A line was not `key: value`.
    #[error("`{0}` is not a `key: value` line")]
    MalformedLine(String),
}

/// A parsed `mta-sts.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsPolicy {
    /// The file verbatim.
    pub raw: String,
    /// What senders are asked to do.
    pub mode: StsMode,
    /// The MX patterns, in order, lowercased.
    pub mx_patterns: Vec<String>,
    /// How long senders may cache this policy, in seconds.
    pub max_age: u64,
}

impl StsPolicy {
    /// Parse a policy file.
    ///
    /// Line endings may be CRLF or LF; RFC 8461 §3.2 specifies CRLF and every
    /// real deployment has at least one server that serves LF.
    pub fn parse(raw: &str) -> Result<Self, StsPolicyError> {
        let mut version_seen = 0_u32;
        let mut mode: Option<StsMode> = None;
        let mut mode_seen = 0_u32;
        let mut max_age: Option<u64> = None;
        let mut max_age_seen = 0_u32;
        let mut mx_patterns = Vec::new();

        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| StsPolicyError::MalformedLine(line.to_owned()))?;
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "version" => {
                    version_seen = version_seen.saturating_add(1);
                    if !value.eq_ignore_ascii_case("STSv1") {
                        return Err(StsPolicyError::Version);
                    }
                }
                "mode" => {
                    mode_seen = mode_seen.saturating_add(1);
                    mode = Some(
                        StsMode::parse(value)
                            .ok_or_else(|| StsPolicyError::ModeValue(value.to_owned()))?,
                    );
                }
                "max_age" => {
                    max_age_seen = max_age_seen.saturating_add(1);
                    let parsed: u64 = value.parse().map_err(|_| StsPolicyError::MaxAge)?;
                    if parsed > MAX_AGE_CEILING {
                        return Err(StsPolicyError::MaxAge);
                    }
                    max_age = Some(parsed);
                }
                "mx" => mx_patterns.push(value.to_ascii_lowercase()),
                // RFC 8461 §3.2 tells senders to ignore unknown keys.
                _ => {}
            }
        }

        if version_seen != 1 {
            return Err(StsPolicyError::Version);
        }
        if mode_seen != 1 {
            return Err(StsPolicyError::Mode);
        }
        if max_age_seen != 1 {
            return Err(StsPolicyError::MaxAge);
        }
        let mode = mode.ok_or(StsPolicyError::Mode)?;
        if mode != StsMode::None && mx_patterns.is_empty() {
            return Err(StsPolicyError::NoMx);
        }

        Ok(Self {
            raw: raw.to_owned(),
            mode,
            mx_patterns,
            max_age: max_age.ok_or(StsPolicyError::MaxAge)?,
        })
    }

    /// Does any pattern in this policy cover `host`?
    #[must_use]
    pub fn covers(&self, host: &str) -> bool {
        self.mx_patterns
            .iter()
            .any(|pattern| mx_pattern_matches(pattern, host))
    }

    /// The live MX hosts this policy fails to cover.
    #[must_use]
    pub fn uncovered<'a>(&self, live_mx: &'a [String]) -> Vec<&'a String> {
        live_mx.iter().filter(|host| !self.covers(host)).collect()
    }
}

/// Does an `mx:` pattern match a hostname?
///
/// RFC 8461 §4.1 with RFC 6125 §6.4.3 DNS-ID rules: a wildcard is only ever the
/// **leftmost** label, and it matches exactly one label. `*.example.com`
/// matches `mail.example.com`, not `example.com` and not `a.b.example.com`.
#[must_use]
pub fn mx_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();

    let Some(suffix) = pattern.strip_prefix("*.") else {
        return pattern == host;
    };
    // A wildcard anywhere but the leftmost label is not a wildcard.
    if suffix.contains('*') {
        return false;
    }
    match host.split_once('.') {
        Some((label, rest)) => !label.is_empty() && rest == suffix,
        None => false,
    }
}

/// What the checker observed about one domain's MTA-STS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsObservation<'a> {
    /// The domain.
    pub domain: &'a str,
    /// The `_mta-sts` TXT values found, if any.
    pub txt_values: &'a [String],
    /// The policy file body, when it could be fetched.
    pub policy_body: Option<&'a str>,
    /// Whether the policy host presented a valid, matching certificate.
    /// `None` when the fetch never got that far.
    pub certificate_valid: Option<bool>,
    /// The domain's live MX hostnames.
    pub live_mx: &'a [String],
}

/// Judge one domain's MTA-STS deployment.
#[must_use]
pub fn evaluate(observation: &MtaStsObservation<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();

    let txt = observation
        .txt_values
        .iter()
        .find(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("v=stsv1")
        })
        .and_then(|value| StsTxtRecord::parse(value).ok());

    let Some(txt) = txt else {
        // No TXT record: MTA-STS is simply not deployed. That is not a fault,
        // and this checker does not invent one — the domain's findings are
        // whatever the rest of the check produced.
        return findings;
    };

    if observation.certificate_valid == Some(false) {
        findings.push(
            Finding::detailed(
                FindingCode::MtaStsCertInvalid,
                format!(
                    "{} does not present a valid certificate, so no sender can trust the policy",
                    policy_host(observation.domain)
                ),
            )
            .with_evidence(policy_url(observation.domain)),
        );
    }

    let Some(body) = observation.policy_body else {
        findings.push(
            Finding::detailed(
                FindingCode::MtaStsTxtWithoutPolicy,
                format!(
                    "_mta-sts.{} announces policy id={} but {} could not be fetched",
                    observation.domain,
                    txt.id,
                    policy_url(observation.domain)
                ),
            )
            .with_evidence(txt.raw),
        );
        return findings;
    };

    match StsPolicy::parse(body) {
        Err(error) => findings.push(
            Finding::detailed(
                FindingCode::MtaStsTxtWithoutPolicy,
                format!(
                    "the policy at {} does not parse: {error}",
                    policy_url(observation.domain)
                ),
            )
            .with_evidence(body.to_owned()),
        ),
        Ok(policy) => findings.extend(check_mx_coverage(&policy, observation.live_mx)),
    }

    findings
}

/// The check that stops mail from silently disappearing.
#[must_use]
pub fn check_mx_coverage(policy: &StsPolicy, live_mx: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let uncovered = policy.uncovered(live_mx);
    if uncovered.is_empty() || policy.mode == StsMode::None {
        return findings;
    }

    let names: Vec<&str> = uncovered.iter().map(|host| host.as_str()).collect();
    let detail = format!(
        "the policy lists [{}] and does not cover [{}], which currently receives mail for \
         this domain",
        policy.mx_patterns.join(", "),
        names.join(", ")
    );

    match policy.mode {
        StsMode::Enforce => findings.push(
            Finding::detailed(FindingCode::MtaStsPolicyMissingLiveMx, detail)
                .with_evidence(policy.raw.clone()),
        ),
        // In testing mode the same gap is real but harmless — senders report it
        // and deliver anyway. Reporting it at full severity would train the
        // operator to ignore the finding that matters.
        StsMode::Testing => findings.push(
            Finding::detailed(FindingCode::MtaStsPolicyMissingLiveMx, detail)
                .at_severity(crate::deliverability::findings::Severity::Warn)
                .with_evidence(policy.raw.clone()),
        ),
        StsMode::None => {}
    }
    findings
}

// ── TLS-RPT, RFC 8460 ───────────────────────────────────────────────────────

/// The name of a domain's TLS-RPT record.
#[must_use]
pub fn tls_rpt_record_name(domain: &str) -> String {
    format!(
        "_smtp._tls.{}",
        domain.trim_matches('.').to_ascii_lowercase()
    )
}

/// Why a TLS-RPT record did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsRptError {
    /// `v=TLSRPTv1` is required, first.
    #[error("a TLS-RPT record must begin with v=TLSRPTv1")]
    VersionMissingOrNotFirst,
    /// `rua=` is required and must hold at least one usable URI.
    #[error("the record has no usable rua= destination")]
    NoDestination,
}

/// A parsed `_smtp._tls.<domain>` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRptRecord {
    /// The record verbatim.
    pub raw: String,
    /// Report destinations, `mailto:` or `https:`.
    pub destinations: Vec<String>,
}

impl TlsRptRecord {
    /// Parse a record.
    pub fn parse(raw: &str) -> Result<Self, TlsRptError> {
        let trimmed = raw.trim();
        let mut tags = trimmed.split(';').filter_map(|segment| {
            let segment = segment.trim();
            (!segment.is_empty()).then(|| {
                segment.split_once('=').map_or_else(
                    || (segment.to_ascii_lowercase(), String::new()),
                    |(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()),
                )
            })
        });

        match tags.next() {
            Some((name, value)) if name == "v" && value.eq_ignore_ascii_case("TLSRPTv1") => {}
            _ => return Err(TlsRptError::VersionMissingOrNotFirst),
        }

        let destinations: Vec<String> = tags
            .find(|(name, _)| name == "rua")
            .map(|(_, value)| {
                value
                    .split(',')
                    .map(|uri| uri.trim().to_owned())
                    .filter(|uri| {
                        let lower = uri.to_ascii_lowercase();
                        lower.starts_with("mailto:") || lower.starts_with("https:")
                    })
                    .collect()
            })
            .unwrap_or_default();

        if destinations.is_empty() {
            return Err(TlsRptError::NoDestination);
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            destinations,
        })
    }
}

/// Report the presence or absence of TLS-RPT.
#[must_use]
pub fn evaluate_tls_rpt(domain: &str, txt_values: &[String]) -> Vec<Finding> {
    let found = txt_values.iter().find(|value| {
        value
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("v=tlsrptv1")
    });
    match found.map(|value| TlsRptRecord::parse(value)) {
        Some(Ok(_)) => Vec::new(),
        Some(Err(error)) => vec![Finding::detailed(
            FindingCode::TlsRptMissing,
            format!(
                "a TLS-RPT record exists at {} but {error}",
                tls_rpt_record_name(domain)
            ),
        )],
        None => vec![Finding::new(FindingCode::TlsRptMissing)],
    }
}

/// TLS-RPT `result-type` values worth alerting an operator about. `[RFC]` — the
/// names are RFC 8460 §4.3; which of them are alert-worthy is `[PRODUCT]`.
pub const ALERTABLE_TLS_RESULT_TYPES: &[&str] = &[
    "starttls-not-supported",
    "certificate-host-mismatch",
    "certificate-expired",
    "certificate-not-trusted",
    "validation-failure",
    "sts-policy-fetch-error",
    "sts-policy-invalid",
    "sts-webpki-invalid",
    "dane-required",
    "tlsa-invalid",
];

/// Share of failed TLS sessions in a day above which the operator is alerted.
/// `[PRODUCT]` — an internal default, not a standard and not a measurement.
pub const TLS_FAILURE_ALERT_RATE: f64 = 0.01;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deliverability::findings::Severity;

    const REAL_POLICY: &str =
        "version: STSv1\nmode: enforce\nmx: mail.example.com\nmx: *.example.net\nmax_age: 604800\n";

    #[test]
    fn names_and_urls() {
        assert_eq!(txt_record_name("Example.COM"), "_mta-sts.example.com");
        assert_eq!(policy_host("example.com"), "mta-sts.example.com");
        assert_eq!(
            policy_url("example.com"),
            "https://mta-sts.example.com/.well-known/mta-sts.txt"
        );
        assert_eq!(tls_rpt_record_name("example.com"), "_smtp._tls.example.com");
    }

    #[test]
    fn txt_record_table() {
        assert_eq!(
            StsTxtRecord::parse("v=STSv1; id=20260805T120000Z;")
                .unwrap()
                .id,
            "20260805T120000Z"
        );
        assert!(StsTxtRecord::parse("v=STSv1;").is_err());
        assert!(StsTxtRecord::parse("id=123; v=STSv1").is_err());
        assert!(StsTxtRecord::parse("v=STSv1; id=").is_err());
        assert!(StsTxtRecord::parse(&format!("v=STSv1; id={}", "a".repeat(33))).is_err());
        assert!(StsTxtRecord::parse("v=STSv1; id=has-a-hyphen").is_err());
        assert!(StsTxtRecord::parse(&format!("v=STSv1; id={}", "a".repeat(32))).is_ok());
    }

    #[test]
    fn parses_a_real_policy() {
        let policy = StsPolicy::parse(REAL_POLICY).unwrap();
        assert_eq!(policy.mode, StsMode::Enforce);
        assert_eq!(policy.max_age, 604_800);
        assert_eq!(
            policy.mx_patterns,
            vec!["mail.example.com".to_owned(), "*.example.net".to_owned()]
        );
    }

    #[test]
    fn policy_table() {
        let cases: &[(&str, bool)] = &[
            (REAL_POLICY, true),
            (
                "version: STSv1\r\nmode: testing\r\nmx: a.example\r\nmax_age: 86400\r\n",
                true,
            ),
            ("version: STSv1\nmode: none\nmax_age: 0\n", true),
            ("version: STSv1\nmode: enforce\nmax_age: 100\n", false), // no mx
            ("mode: enforce\nmx: a.example\nmax_age: 100\n", false),  // no version
            ("version: STSv1\nmx: a.example\nmax_age: 100\n", false), // no mode
            ("version: STSv1\nmode: enforce\nmx: a.example\n", false), // no max_age
            (
                "version: STSv1\nmode: sometimes\nmx: a.example\nmax_age: 100\n",
                false,
            ),
            (
                &format!(
                    "version: STSv1\nmode: enforce\nmx: a.example\nmax_age: {}\n",
                    MAX_AGE_CEILING + 1
                ),
                false,
            ),
            // duplicated singletons
            (
                "version: STSv1\nversion: STSv1\nmode: enforce\nmx: a.example\nmax_age: 100\n",
                false,
            ),
        ];
        for (body, ok) in cases {
            assert_eq!(
                StsPolicy::parse(body).is_ok(),
                *ok,
                "{body:?} -> {:?}",
                StsPolicy::parse(body)
            );
        }
    }

    #[test]
    fn unknown_keys_are_ignored_rather_than_fatal() {
        let policy = StsPolicy::parse(
            "version: STSv1\nmode: enforce\nmx: a.example\nmax_age: 100\nfuture_key: whatever\n",
        )
        .unwrap();
        assert_eq!(policy.mx_patterns.len(), 1);
    }

    #[test]
    fn wildcards_match_exactly_one_leftmost_label() {
        assert!(mx_pattern_matches("*.example.net", "mail.example.net"));
        assert!(mx_pattern_matches("*.example.net", "MAIL.EXAMPLE.NET"));
        assert!(!mx_pattern_matches("*.example.net", "example.net"));
        assert!(
            !mx_pattern_matches("*.example.net", "a.mail.example.net"),
            "a wildcard matches one label, RFC 6125 §6.4.3"
        );
        assert!(!mx_pattern_matches(
            "mail.*.example.net",
            "mail.a.example.net"
        ));
        assert!(mx_pattern_matches("mail.example.com.", "mail.example.com"));
    }

    #[test]
    fn an_enforce_policy_missing_a_live_mx_is_an_error() {
        let policy = StsPolicy::parse(REAL_POLICY).unwrap();
        let live = vec![
            "mail.example.com".to_owned(),
            "backup.example.net".to_owned(),
            "legacy.example.org".to_owned(),
        ];
        let findings = check_mx_coverage(&policy, &live);
        assert_eq!(findings.len(), 1);
        let finding = findings.first().expect("one finding");
        assert_eq!(finding.code, FindingCode::MtaStsPolicyMissingLiveMx);
        assert_eq!(finding.severity, Severity::Fail);
        assert!(finding.blocks_readiness());
        assert!(
            finding
                .detail
                .as_ref()
                .is_some_and(|detail| detail.contains("legacy.example.org")),
            "the operator must be told which host is missing"
        );
    }

    #[test]
    fn the_same_gap_in_testing_mode_is_only_a_warning() {
        let policy = StsPolicy::parse(
            "version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 86400\n",
        )
        .unwrap();
        let findings = check_mx_coverage(&policy, &["other.example.com".to_owned()]);
        assert_eq!(findings.first().map(|f| f.severity), Some(Severity::Warn));
        assert!(findings.iter().all(|finding| !finding.blocks_readiness()));
    }

    #[test]
    fn a_covering_policy_produces_nothing() {
        let policy = StsPolicy::parse(REAL_POLICY).unwrap();
        assert!(
            check_mx_coverage(
                &policy,
                &["mail.example.com".to_owned(), "mx1.example.net".to_owned()]
            )
            .is_empty()
        );
    }

    #[test]
    fn a_txt_record_without_a_policy_file_is_a_finding() {
        let txt = vec!["v=STSv1; id=20260805".to_owned()];
        let findings = evaluate(&MtaStsObservation {
            domain: "example.com",
            txt_values: &txt,
            policy_body: None,
            certificate_valid: Some(true),
            live_mx: &["mail.example.com".to_owned()],
        });
        assert_eq!(
            findings.first().map(|finding| finding.code),
            Some(FindingCode::MtaStsTxtWithoutPolicy)
        );
    }

    #[test]
    fn no_txt_record_means_mta_sts_is_simply_not_deployed() {
        let findings = evaluate(&MtaStsObservation {
            domain: "example.com",
            txt_values: &[],
            policy_body: None,
            certificate_valid: None,
            live_mx: &["mail.example.com".to_owned()],
        });
        assert!(
            findings.is_empty(),
            "not deploying an optional inbound protection is not a fault"
        );
    }

    #[test]
    fn an_invalid_certificate_is_reported() {
        let txt = vec!["v=STSv1; id=20260805".to_owned()];
        let findings = evaluate(&MtaStsObservation {
            domain: "example.com",
            txt_values: &txt,
            policy_body: Some(REAL_POLICY),
            certificate_valid: Some(false),
            live_mx: &["mail.example.com".to_owned()],
        });
        assert!(
            findings
                .iter()
                .any(|finding| finding.code == FindingCode::MtaStsCertInvalid)
        );
    }

    #[test]
    fn tls_rpt_table() {
        let record = TlsRptRecord::parse("v=TLSRPTv1; rua=mailto:tlsrpt@example.com").unwrap();
        assert_eq!(record.destinations, vec!["mailto:tlsrpt@example.com"]);

        let two =
            TlsRptRecord::parse("v=TLSRPTv1; rua=mailto:a@example.com,https://example.com/tlsrpt")
                .unwrap();
        assert_eq!(two.destinations.len(), 2);

        assert!(TlsRptRecord::parse("v=TLSRPTv1;").is_err());
        assert!(TlsRptRecord::parse("rua=mailto:a@example.com; v=TLSRPTv1").is_err());
        assert!(TlsRptRecord::parse("v=TLSRPTv1; rua=ftp://example.com").is_err());
    }

    #[test]
    fn a_missing_tls_rpt_record_is_informational() {
        let findings = evaluate_tls_rpt("example.com", &[]);
        assert_eq!(
            findings.first().map(|finding| finding.code),
            Some(FindingCode::TlsRptMissing)
        );
        assert_eq!(
            findings.first().map(|finding| finding.severity),
            Some(Severity::Info)
        );

        assert!(
            evaluate_tls_rpt(
                "example.com",
                &["v=TLSRPTv1; rua=mailto:tlsrpt@example.com".to_owned()]
            )
            .is_empty()
        );
    }
}
