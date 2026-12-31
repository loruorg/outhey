//! DMARC: record parsing, alignment, the tree walk, and the policy ladder.
//!
//! Implemented against **RFC 9989** (`DMARCbis`, May 2026), which obsoletes the
//! Informational RFC 7489 and RFC 9091, while staying tolerant of 7489-era
//! records — which are still the overwhelming majority of what is published.
//! The two visible consequences:
//!
//! * `pct=` was **removed** by RFC 9989. It is still parsed, because ignoring a
//!   tag you cannot see is worse than tolerating it, and it raises
//!   [`FindingCode::DmarcPctTagRemovedIn9989`] so the operator learns their
//!   staged rollout is not staged at 9989 receivers.
//! * Organizational-domain discovery is a **DNS tree walk** ([`TreeWalk`]),
//!   not a Public Suffix List lookup. The PSL survives only as an offline hint
//!   ([`HeuristicOrgDomain`]) for evaluating legacy behaviour and for UI text.
//!
//! # Alignment is the concept operators get wrong
//!
//! DMARC passes when **either** authentication path both verifies *and* aligns
//! with the `From:` header domain. A perfect SPF record on the envelope domain
//! does nothing for a campaign whose `From:` is a different domain, and that is
//! the single most common "but my SPF is green" support conversation. See
//! [`evaluate`].

use core::fmt;

use crate::deliverability::findings::{Finding, FindingCode};

/// DNS queries the tree walk may spend. RFC 9989 §4.10. `[RFC]`
pub const TREE_WALK_MAX_QUERIES: u8 = 8;

/// Where the walk starts for a very deep name: names with 8 or more labels are
/// shortened to this many before the first query. RFC 9989 §4.10. `[RFC]`
pub const TREE_WALK_START_LABELS: usize = 7;

/// Days of aggregate-report evidence this product wants before recommending the
/// next rung of the policy ladder. `[PRODUCT]`
///
/// Not a standard, and deliberately conservative: advancing to `quarantine`
/// without reports is how a forgotten invoicing tool stops delivering.
pub const LADDER_EVIDENCE_DAYS: u32 = 14;

// ── Enumerations ────────────────────────────────────────────────────────────

/// The requested policy: the rungs of the ladder, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DmarcPolicy {
    /// Monitor only. Satisfies the bulk-sender minimum, enforces nothing.
    None,
    /// Deliver to spam.
    Quarantine,
    /// Reject at SMTP time.
    Reject,
}

impl DmarcPolicy {
    /// The tag value as published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    /// The next rung up, or `None` at the top.
    ///
    /// The ladder is `none → quarantine → reject`. RFC 9989 replaced `pct=`
    /// with `t=y` (test mode), so the intermediate step is
    /// "quarantine with `t=y`" rather than "quarantine at 10%" — see
    /// [`LadderStep`].
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::None => Some(Self::Quarantine),
            Self::Quarantine => Some(Self::Reject),
            Self::Reject => None,
        }
    }

    /// Does this policy enforce anything? BIMI, among others, requires it.
    #[must_use]
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::Quarantine | Self::Reject)
    }
}

impl fmt::Display for DmarcPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifier alignment mode. RFC 9989 §3.2.10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlignmentMode {
    /// `r` — the two domains share an Organizational Domain. The default.
    Relaxed,
    /// `s` — the two domains are identical.
    Strict,
}

impl AlignmentMode {
    /// The tag value as published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "r",
            Self::Strict => "s",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "r" => Some(Self::Relaxed),
            "s" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// The `psd=` tag: is this name a Public Suffix Domain? RFC 9989 §4.10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsdFlag {
    /// `y` — this name is a public suffix, so the Org Domain is one level below.
    Yes,
    /// `n` — this name is the Organizational Domain; stop walking.
    No,
    /// `u` — unknown, the default. Keep walking.
    Unknown,
}

impl PsdFlag {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "y" => Some(Self::Yes),
            "n" => Some(Self::No),
            "u" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// The `fo=` failure-reporting request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "the tag values are `fo=0|1|d|s` and every one of them is about a failure; renaming them away from the RFC's own vocabulary would be worse"
)]
pub enum FailureOptions {
    /// `0` — report only if every mechanism fails. The default.
    AllFail,
    /// `1` — report if any mechanism fails. What an operator actually wants.
    AnyFail,
    /// `d` — report on a DKIM failure.
    DkimFail,
    /// `s` — report on an SPF failure.
    SpfFail,
}

// ── The record ──────────────────────────────────────────────────────────────

/// Why a DMARC record did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DmarcParseError {
    /// The record is empty.
    #[error("the record is empty")]
    Empty,
    /// `v=DMARC1` is required and MUST be first. RFC 9989 §6.4.
    #[error("a DMARC record must begin with v=DMARC1")]
    VersionMissingOrNotFirst,
    /// `v=` names a version this build does not implement.
    #[error("unsupported DMARC version `{0}`")]
    UnsupportedVersion(String),
    /// A tag was not `name=value`.
    #[error("`{0}` is not a name=value tag")]
    MalformedTag(String),
    /// `p=` is required on a record at the Org Domain, and its value is fixed.
    #[error("`p={0}` is not one of none, quarantine, reject")]
    BadPolicy(String),
    /// A tag whose value is constrained carried something else.
    #[error("`{tag}={value}` is not a permitted value")]
    BadTagValue {
        /// The tag name.
        tag: &'static str,
        /// What was published.
        value: String,
    },
}

/// One report destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportUri {
    /// The URI as published, e.g. `mailto:dmarc@example.com`.
    pub uri: String,
    /// The scheme, lowercased: `mailto` or `https`.
    pub scheme: String,
    /// The destination domain — the mail domain for `mailto:`, the host for
    /// `https:`. This is what external-destination authorisation keys on.
    pub domain: Option<String>,
    /// The optional `!16m` maximum-size suffix, verbatim.
    pub max_size: Option<String>,
}

impl ReportUri {
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let (uri, max_size) = match text.split_once('!') {
            Some((uri, size)) => (uri.trim(), Some(size.trim().to_owned())),
            None => (text, None),
        };
        let (scheme, rest) = uri.split_once(':')?;
        let scheme = scheme.trim().to_ascii_lowercase();
        let domain = match scheme.as_str() {
            "mailto" => rest.rsplit_once('@').map(|(_, domain)| domain.to_owned()),
            "https" | "http" => rest
                .trim_start_matches('/')
                .split(['/', ':'])
                .next()
                .map(str::to_owned),
            _ => None,
        };
        Some(Self {
            uri: uri.to_owned(),
            scheme,
            domain: domain.map(|domain| domain.trim_end_matches('.').to_ascii_lowercase()),
            max_size,
        })
    }
}

/// A parsed `_dmarc.<domain>` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcRecord {
    /// The record verbatim.
    pub raw: String,
    /// `p=` — required at the Org Domain.
    pub policy: Option<DmarcPolicy>,
    /// `sp=` — policy for existing subdomains. Inherits `p` when absent.
    pub subdomain_policy: Option<DmarcPolicy>,
    /// `np=` — policy for **non-existent** subdomains. New in RFC 9989.
    /// Inherits `sp`, then `p`.
    pub nonexistent_policy: Option<DmarcPolicy>,
    /// `adkim=`, defaulting to relaxed.
    pub dkim_alignment: AlignmentMode,
    /// `aspf=`, defaulting to relaxed.
    pub spf_alignment: AlignmentMode,
    /// `rua=` aggregate report destinations.
    pub aggregate_reports: Vec<ReportUri>,
    /// `ruf=` failure report destinations.
    pub failure_reports: Vec<ReportUri>,
    /// `fo=` requests.
    pub failure_options: Vec<FailureOptions>,
    /// `t=y` — test mode. New in RFC 9989; replaces `pct=`.
    pub test_mode: bool,
    /// `psd=`.
    pub psd: PsdFlag,
    /// `pct=` if present. **Removed by RFC 9989**; parsed so it can be flagged.
    pub legacy_pct: Option<u8>,
    /// Every tag, in order, including ones with no meaning in 9989.
    pub tags: Vec<(String, String)>,
}

impl DmarcRecord {
    /// Parse a record.
    pub fn parse(raw: &str) -> Result<Self, DmarcParseError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DmarcParseError::Empty);
        }

        let mut tags: Vec<(String, String)> = Vec::new();
        for segment in trimmed.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (name, value) = segment
                .split_once('=')
                .ok_or_else(|| DmarcParseError::MalformedTag(segment.to_owned()))?;
            tags.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }

        match tags.first() {
            Some((name, value)) if name == "v" => {
                if !value.eq_ignore_ascii_case("DMARC1") {
                    return Err(DmarcParseError::UnsupportedVersion(value.clone()));
                }
            }
            _ => return Err(DmarcParseError::VersionMissingOrNotFirst),
        }

        let get = |name: &str| {
            tags.iter()
                .find(|(tag, _)| tag == name)
                .map(|(_, value)| value.as_str())
        };
        let policy_tag = |name: &'static str| -> Result<Option<DmarcPolicy>, DmarcParseError> {
            get(name)
                .map(|value| {
                    DmarcPolicy::parse(value).ok_or_else(|| {
                        if name == "p" {
                            DmarcParseError::BadPolicy(value.to_owned())
                        } else {
                            DmarcParseError::BadTagValue {
                                tag: name,
                                value: value.to_owned(),
                            }
                        }
                    })
                })
                .transpose()
        };
        let alignment = |name: &'static str| -> Result<AlignmentMode, DmarcParseError> {
            match get(name) {
                None => Ok(AlignmentMode::Relaxed),
                Some(value) => AlignmentMode::parse(value).ok_or(DmarcParseError::BadTagValue {
                    tag: name,
                    value: value.to_owned(),
                }),
            }
        };
        let uris = |name: &str| {
            get(name).map_or_else(Vec::new, |value| {
                value.split(',').filter_map(ReportUri::parse).collect()
            })
        };

        let failure_options = get("fo").map_or_else(Vec::new, |value| {
            value
                .split(':')
                .filter_map(|option| match option.trim().to_ascii_lowercase().as_str() {
                    "0" => Some(FailureOptions::AllFail),
                    "1" => Some(FailureOptions::AnyFail),
                    "d" => Some(FailureOptions::DkimFail),
                    "s" => Some(FailureOptions::SpfFail),
                    _ => None,
                })
                .collect()
        });

        Ok(Self {
            raw: trimmed.to_owned(),
            policy: policy_tag("p")?,
            subdomain_policy: policy_tag("sp")?,
            nonexistent_policy: policy_tag("np")?,
            dkim_alignment: alignment("adkim")?,
            spf_alignment: alignment("aspf")?,
            aggregate_reports: uris("rua"),
            failure_reports: uris("ruf"),
            failure_options,
            test_mode: get("t").is_some_and(|value| value.eq_ignore_ascii_case("y")),
            psd: get("psd")
                .and_then(PsdFlag::parse)
                .unwrap_or(PsdFlag::Unknown),
            legacy_pct: get("pct").and_then(|value| value.parse().ok()),
            tags,
        })
    }

    /// The policy that applies to an **existing** subdomain: `sp`, else `p`.
    #[must_use]
    pub fn effective_subdomain_policy(&self) -> Option<DmarcPolicy> {
        self.subdomain_policy.or(self.policy)
    }

    /// The policy that applies to a **non-existent** subdomain: `np`, else `sp`,
    /// else `p`. RFC 9989's addition, and the cheap win — there is no
    /// legitimate mail from a name that does not exist.
    #[must_use]
    pub fn effective_nonexistent_policy(&self) -> Option<DmarcPolicy> {
        self.nonexistent_policy
            .or(self.subdomain_policy)
            .or(self.policy)
    }

    /// Findings visible from the record text alone.
    #[must_use]
    pub fn static_findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();

        if self.policy == Some(DmarcPolicy::None) {
            findings.push(
                Finding::detailed(
                    FindingCode::DmarcPolicyNone,
                    "p=none satisfies the bulk-sender minimum and enforces nothing; \
                     the domain stays spoofable",
                )
                .with_evidence(self.raw.clone()),
            );
        }
        if self.aggregate_reports.is_empty() {
            findings.push(Finding::detailed(
                FindingCode::DmarcNoRua,
                "no rua= address, so no aggregate reports arrive and the policy ladder \
                 has no evidence to advance on",
            ));
        }
        if self.legacy_pct.is_some() {
            findings.push(
                Finding::detailed(
                    FindingCode::DmarcPctTagRemovedIn9989,
                    "pct= was removed in RFC 9989; receivers implementing it apply the \
                     policy to all mail, so this rollout is not partial",
                )
                .with_evidence(self.raw.clone()),
            );
        }
        if self.nonexistent_policy.is_none() {
            findings.push(Finding::detailed(
                FindingCode::DmarcNoNpTag,
                "np= is unset, so non-existent subdomains inherit a weaker policy than \
                 they need — there is no legitimate mail from a name that does not exist",
            ));
        }

        findings
    }
}

// ── Alignment ───────────────────────────────────────────────────────────────

/// Something that can answer "what is the Organizational Domain of this name".
///
/// The authoritative answer comes from [`TreeWalk`], which needs DNS. This
/// trait lets alignment be computed with whatever answer the caller already
/// has — the walk's result, or the offline heuristic — without alignment itself
/// needing I/O.
pub trait OrgDomainResolver {
    /// The Organizational Domain of `domain`, lowercased and without a trailing
    /// dot.
    fn org_domain(&self, domain: &str) -> String;
}

/// The offline fallback: a small suffix table.
///
/// **Not** a Public Suffix List, and not a substitute for the tree walk. It
/// exists so the UI can say something sensible before DNS has been consulted,
/// and so legacy RFC 7489 behaviour can be modelled in a test. Anything that
/// gates sending uses [`TreeWalk`].
#[derive(Debug, Clone, Default)]
pub struct HeuristicOrgDomain;

/// Two-label public suffixes common enough to be worth the offline hint.
const HEURISTIC_TWO_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "sch.uk", "co.jp", "or.jp", "ne.jp",
    "ac.jp", "go.jp", "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "net.nz",
    "org.nz", "com.br", "net.br", "org.br", "gov.br", "co.za", "org.za", "com.mx", "com.ar",
    "com.sg", "com.hk", "com.tr", "com.cn", "com.tw", "co.in", "net.in", "org.in", "co.kr",
    "or.kr", "com.pl", "com.ua",
];

impl OrgDomainResolver for HeuristicOrgDomain {
    fn org_domain(&self, domain: &str) -> String {
        let domain = normalise(domain);
        let labels: Vec<&str> = domain
            .split('.')
            .filter(|label| !label.is_empty())
            .collect();
        if labels.len() <= 2 {
            return domain;
        }
        let last_two = labels
            .get(labels.len().saturating_sub(2)..)
            .unwrap_or_default()
            .join(".");
        let keep = if HEURISTIC_TWO_LABEL_SUFFIXES.contains(&last_two.as_str()) {
            3
        } else {
            2
        };
        labels
            .get(labels.len().saturating_sub(keep)..)
            .unwrap_or_default()
            .join(".")
    }
}

fn normalise(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Do two identifiers align?
///
/// Strict requires equality; relaxed requires a shared Organizational Domain
/// (RFC 9989 §3.2.10).
#[must_use]
pub fn aligned(
    authenticated_domain: &str,
    from_domain: &str,
    mode: AlignmentMode,
    resolver: &impl OrgDomainResolver,
) -> bool {
    let authenticated = normalise(authenticated_domain);
    let from = normalise(from_domain);
    match mode {
        AlignmentMode::Strict => authenticated == from,
        AlignmentMode::Relaxed => {
            authenticated == from
                || resolver.org_domain(&authenticated) == resolver.org_domain(&from)
        }
    }
}

/// The outcome of one authentication method for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    /// It verified.
    Pass,
    /// It did not.
    Fail,
    /// It was not attempted, or the result is unavailable.
    None,
}

/// One DKIM signature's verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSignatureResult {
    /// The signature's `d=` domain.
    pub signing_domain: String,
    /// Whether the signature verified.
    pub result: AuthResult,
}

/// Everything DMARC needs to know about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageAuth {
    /// The `From:` header domain — the identity DMARC protects.
    pub header_from_domain: String,
    /// The `MAIL FROM` (RFC 5321) domain SPF authenticated.
    pub mail_from_domain: Option<String>,
    /// The SPF result for that domain.
    pub spf_result: AuthResult,
    /// Every DKIM signature observed.
    pub dkim_signatures: Vec<DkimSignatureResult>,
}

/// Which path carried a message to a DMARC pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassingPath {
    /// An aligned, verified DKIM signature. Survives forwarding.
    Dkim,
    /// An aligned SPF pass. Does not survive forwarding.
    Spf,
    /// Both.
    Both,
    /// Neither: DMARC fails.
    Neither,
}

/// The DMARC evaluation of one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcEvaluation {
    /// Which paths passed.
    pub path: PassingPath,
    /// The disposition the record requests for a failing message.
    pub disposition: DmarcPolicy,
    /// Findings for the live-alignment surface.
    pub findings: Vec<Finding>,
}

impl DmarcEvaluation {
    /// Did DMARC pass?
    #[must_use]
    pub const fn passed(&self) -> bool {
        !matches!(self.path, PassingPath::Neither)
    }
}

/// Evaluate one message against one record.
///
/// This is the only check that proves the chain end to end, which is why the
/// product runs it as a live self-test on mailbox connect rather than inferring
/// it from DNS (`research-deliverability.md` §1.10.4).
#[must_use]
pub fn evaluate(
    record: &DmarcRecord,
    auth: &MessageAuth,
    resolver: &impl OrgDomainResolver,
) -> DmarcEvaluation {
    let dkim_ok = auth.dkim_signatures.iter().any(|signature| {
        signature.result == AuthResult::Pass
            && aligned(
                &signature.signing_domain,
                &auth.header_from_domain,
                record.dkim_alignment,
                resolver,
            )
    });
    let spf_ok = auth.spf_result == AuthResult::Pass
        && auth.mail_from_domain.as_ref().is_some_and(|mail_from| {
            aligned(
                mail_from,
                &auth.header_from_domain,
                record.spf_alignment,
                resolver,
            )
        });

    let path = match (dkim_ok, spf_ok) {
        (true, true) => PassingPath::Both,
        (true, false) => PassingPath::Dkim,
        (false, true) => PassingPath::Spf,
        (false, false) => PassingPath::Neither,
    };

    let mut findings = Vec::new();
    match path {
        PassingPath::Neither => findings.push(Finding::detailed(
            FindingCode::AlignNoPassingPath,
            format!(
                "neither an aligned DKIM signature nor an aligned SPF pass for From: {}",
                auth.header_from_domain
            ),
        )),
        PassingPath::Spf => findings.push(Finding::detailed(
            FindingCode::AlignSpfOnly,
            "DMARC currently survives on the SPF path alone; a forwarded copy of this \
             message would fail",
        )),
        PassingPath::Dkim | PassingPath::Both => {}
    }

    DmarcEvaluation {
        path,
        disposition: record.policy.unwrap_or(DmarcPolicy::None),
        findings,
    }
}

// ── The tree walk ───────────────────────────────────────────────────────────

/// One name the walk needs a `_dmarc` TXT answer for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeWalkQuery {
    /// The name to query, already prefixed: `_dmarc.example.com`.
    pub name: String,
    /// The domain that name belongs to, for the result.
    pub domain: String,
}

/// Where the applied policy came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySource {
    /// A record published at the exact name being checked.
    Exact,
    /// Inherited from the Organizational Domain's `p=`.
    OrganizationalDomain,
    /// Inherited from the Organizational Domain's `sp=`.
    SubdomainPolicy,
    /// Inherited from the Organizational Domain's `np=`.
    NonExistentSubdomainPolicy,
    /// Nothing was found anywhere.
    NoRecord,
}

/// The result of a completed walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeWalkResult {
    /// The name the walk started at.
    pub queried_domain: String,
    /// The Organizational Domain, as decided by the walk.
    pub org_domain: String,
    /// The record that decided it, if any.
    pub record: Option<DmarcRecord>,
    /// The name that record was published at.
    pub record_domain: Option<String>,
    /// How the applied policy was arrived at.
    pub source: PolicySource,
    /// The policy in force for the queried name.
    pub policy: Option<DmarcPolicy>,
    /// DNS queries spent, never above [`TREE_WALK_MAX_QUERIES`].
    pub queries_used: u8,
    /// Findings from the walk itself.
    pub findings: Vec<Finding>,
}

/// Whether the name being checked exists in DNS.
///
/// Only matters for choosing between `sp=` and `np=`: RFC 9989's `np=` applies
/// to names that do not resolve at all, which is a different (and much safer)
/// case than a subdomain that exists but is not meant to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameExistence {
    /// The name resolves.
    Exists,
    /// NXDOMAIN.
    DoesNotExist,
    /// Not checked.
    Unknown,
}

/// The RFC 9989 §4.10 DNS tree walk, as a state machine the caller drives.
///
/// Same shape and same reason as [`crate::deliverability::spf::SpfExpansion`]:
/// the algorithm is adaptive, this crate has no I/O, so the caller supplies
/// answers one at a time. [`walk`] is the synchronous convenience driver.
#[derive(Debug)]
pub struct TreeWalk {
    queried_domain: String,
    existence: NameExistence,
    remaining: Vec<String>,
    pending: Option<String>,
    queries_used: u8,
    /// Every record found, nearest name first.
    found: Vec<(String, DmarcRecord)>,
    stop: Option<String>,
    parse_error: Option<(String, DmarcParseError)>,
}

impl TreeWalk {
    /// Start a walk at `domain`.
    #[must_use]
    pub fn start(domain: &str, existence: NameExistence) -> Self {
        let domain = normalise(domain);
        let labels: Vec<&str> = domain
            .split('.')
            .filter(|label| !label.is_empty())
            .collect();

        // RFC 9989 §4.10: names with 8 or more labels start the walk shortened
        // to seven, because the walk itself is capped at eight queries.
        let start_at = labels.len().min(TREE_WALK_START_LABELS);
        let mut names = Vec::new();
        for keep in (2..=start_at).rev() {
            if let Some(slice) = labels.get(labels.len().saturating_sub(keep)..) {
                names.push(slice.join("."));
            }
        }
        // The exact name is queried first even when it was shortened away.
        if names.first().map(String::as_str) != Some(domain.as_str()) {
            names.insert(0, domain.clone());
        }
        names.dedup();
        names.reverse(); // pop() takes the longest name first

        Self {
            queried_domain: domain,
            existence,
            remaining: names,
            pending: None,
            queries_used: 0,
            found: Vec::new(),
            stop: None,
            parse_error: None,
        }
    }

    /// The next `_dmarc` name to query, or `None` when the walk is complete.
    pub fn pending(&mut self) -> Option<TreeWalkQuery> {
        if self.pending.is_some() {
            return self.pending.clone().map(|domain| TreeWalkQuery {
                name: format!("_dmarc.{domain}"),
                domain,
            });
        }
        if self.stop.is_some() || self.queries_used >= TREE_WALK_MAX_QUERIES {
            return None;
        }
        let domain = self.remaining.pop()?;
        self.pending = Some(domain.clone());
        Some(TreeWalkQuery {
            name: format!("_dmarc.{domain}"),
            domain,
        })
    }

    /// Supply the TXT values found at the pending name. An empty slice means
    /// no record.
    pub fn answer(&mut self, values: &[String]) {
        let Some(domain) = self.pending.take() else {
            return;
        };
        self.queries_used = self.queries_used.saturating_add(1);

        let Some(text) = values.iter().find(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("v=dmarc1")
        }) else {
            return;
        };

        match DmarcRecord::parse(text) {
            Err(error) => {
                if self.parse_error.is_none() {
                    self.parse_error = Some((domain, error));
                }
            }
            Ok(record) => {
                // `psd=n` says "this is the Organizational Domain": stop here.
                // `psd=y` says "this name is a public suffix", so the Org
                // Domain is the previous (longer) name we looked at.
                let psd = record.psd;
                self.found.push((domain.clone(), record));
                match psd {
                    PsdFlag::No => self.stop = Some(domain),
                    PsdFlag::Yes => {
                        self.stop = Some(self.longer_name_than(&domain).unwrap_or(domain));
                    }
                    PsdFlag::Unknown => {}
                }
            }
        }
    }

    fn longer_name_than(&self, domain: &str) -> Option<String> {
        self.found
            .iter()
            .map(|(name, _)| name.clone())
            .filter(|name| name != domain && name.ends_with(domain))
            .max_by_key(String::len)
    }

    /// Finish the walk.
    ///
    /// Finishing while names remain unqueried is legal — the caller may have
    /// run out of time or budget — and yields the best answer found so far,
    /// with `queries_used` saying how much of the walk actually happened.
    pub fn finish(self) -> TreeWalkResult {
        let mut findings = Vec::new();

        if let Some((domain, error)) = &self.parse_error {
            findings.push(Finding::detailed(
                FindingCode::DmarcParseError,
                format!("the record at _dmarc.{domain} does not parse: {error}"),
            ));
        }

        // Absent an explicit `psd`, the record with the fewest labels wins.
        let chosen = self.stop.clone().and_then(|stop| {
            self.found
                .iter()
                .find(|(name, _)| *name == stop)
                .cloned()
                .or_else(|| self.fewest_labels())
        });
        let chosen = chosen.or_else(|| self.fewest_labels());

        let exact = self
            .found
            .iter()
            .find(|(name, _)| *name == self.queried_domain)
            .cloned();

        let (record_domain, record, source, policy) = match (exact, chosen) {
            (Some((domain, record)), _) => {
                let policy = record.policy;
                (Some(domain), Some(record), PolicySource::Exact, policy)
            }
            (None, Some((domain, record))) => {
                let (source, policy) = match self.existence {
                    NameExistence::DoesNotExist => (
                        PolicySource::NonExistentSubdomainPolicy,
                        record.effective_nonexistent_policy(),
                    ),
                    NameExistence::Exists | NameExistence::Unknown => {
                        if domain == self.queried_domain {
                            (PolicySource::OrganizationalDomain, record.policy)
                        } else {
                            (
                                PolicySource::SubdomainPolicy,
                                record.effective_subdomain_policy(),
                            )
                        }
                    }
                };
                (Some(domain), Some(record), source, policy)
            }
            (None, None) => (None, None, PolicySource::NoRecord, None),
        };

        match source {
            PolicySource::NoRecord => findings.push(Finding::detailed(
                FindingCode::DmarcMissing,
                format!(
                    "no DMARC record at _dmarc.{} or at any parent within the \
                     {TREE_WALK_MAX_QUERIES}-query tree walk",
                    self.queried_domain
                ),
            )),
            PolicySource::Exact => {}
            _ => findings.push(Finding::detailed(
                FindingCode::DmarcTreeWalkInherited,
                format!(
                    "no record at _dmarc.{}; the tree walk found one at _dmarc.{}",
                    self.queried_domain,
                    record_domain.clone().unwrap_or_default()
                ),
            )),
        }

        if let Some(record) = &record {
            findings.extend(record.static_findings());
        }
        if findings.is_empty() {
            findings.push(Finding::detailed(
                FindingCode::DmarcPass,
                format!(
                    "p={} at _dmarc.{}",
                    policy.unwrap_or(DmarcPolicy::None),
                    record_domain.clone().unwrap_or_default()
                ),
            ));
        }

        let org_domain = self
            .stop
            .clone()
            .or_else(|| self.fewest_labels().map(|(domain, _)| domain))
            .unwrap_or_else(|| HeuristicOrgDomain.org_domain(&self.queried_domain));

        TreeWalkResult {
            queried_domain: self.queried_domain,
            org_domain,
            record,
            record_domain,
            source,
            policy,
            queries_used: self.queries_used,
            findings,
        }
    }

    fn fewest_labels(&self) -> Option<(String, DmarcRecord)> {
        self.found
            .iter()
            .min_by_key(|(name, _)| name.split('.').count())
            .cloned()
    }
}

/// A source of `_dmarc` TXT answers, for synchronous callers and tests.
pub trait DmarcZone {
    /// The TXT values at `name`. Empty for NXDOMAIN or NODATA.
    fn txt(&self, name: &str) -> Vec<String>;
}

/// Run a walk to completion against a synchronous zone.
pub fn walk(domain: &str, existence: NameExistence, zone: &impl DmarcZone) -> TreeWalkResult {
    let mut walk = TreeWalk::start(domain, existence);
    while let Some(query) = walk.pending() {
        let values = zone.txt(&query.name);
        walk.answer(&values);
    }
    walk.finish()
}

/// A zone backed by a fixed table.
#[derive(Debug, Default, Clone)]
pub struct StaticDmarcZone {
    entries: Vec<(String, Vec<String>)>,
}

impl StaticDmarcZone {
    /// An empty zone.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `record` at `_dmarc.<domain>`.
    #[must_use]
    pub fn with(mut self, domain: &str, record: &str) -> Self {
        self.entries.push((
            format!("_dmarc.{}", normalise(domain)),
            vec![record.to_owned()],
        ));
        self
    }
}

impl DmarcZone for StaticDmarcZone {
    fn txt(&self, name: &str) -> Vec<String> {
        let name = normalise(name);
        self.entries
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, values)| values.clone())
            .unwrap_or_default()
    }
}

// ── External report destinations ────────────────────────────────────────────

/// The name a destination domain must publish to accept reports for
/// `policy_domain`. RFC 9990 (RFC 7489 §7.1 in the legacy spec).
///
/// Without it, reports are silently not sent — an invisible failure, which is
/// why the checker verifies it rather than assuming.
#[must_use]
pub fn external_authorization_name(policy_domain: &str, destination_domain: &str) -> String {
    format!(
        "{}._report._dmarc.{}",
        normalise(policy_domain),
        normalise(destination_domain)
    )
}

/// The value that authorisation record must carry.
pub const EXTERNAL_AUTHORIZATION_VALUE: &str = "v=DMARC1";

/// Is this report destination external to the policy domain?
#[must_use]
pub fn is_external_destination(
    policy_domain: &str,
    destination_domain: &str,
    resolver: &impl OrgDomainResolver,
) -> bool {
    resolver.org_domain(policy_domain) != resolver.org_domain(destination_domain)
}

/// Check every `rua`/`ruf` destination's authorisation.
///
/// `authorized` answers "does `<policy>._report._dmarc.<destination>` carry a
/// `v=DMARC1` record" — the caller does that lookup.
#[must_use]
pub fn check_external_destinations(
    policy_domain: &str,
    record: &DmarcRecord,
    resolver: &impl OrgDomainResolver,
    mut authorized: impl FnMut(&str) -> bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let destinations = record
        .aggregate_reports
        .iter()
        .chain(record.failure_reports.iter());
    for uri in destinations {
        let Some(domain) = uri.domain.as_deref() else {
            continue;
        };
        if !is_external_destination(policy_domain, domain, resolver) {
            continue;
        }
        let name = external_authorization_name(policy_domain, domain);
        if !authorized(&name) {
            findings.push(
                Finding::detailed(
                    FindingCode::DmarcExternalRuaUnauthorized,
                    format!(
                        "reports for {policy_domain} are sent to {}, and {domain} has not \
                         authorised it — the reports are being dropped, silently",
                        uri.uri
                    ),
                )
                .with_evidence(format!("{name} IN TXT \"{EXTERNAL_AUTHORIZATION_VALUE}\"")),
            );
        }
    }
    findings
}

// ── The policy ladder ───────────────────────────────────────────────────────

/// One rung of the staged rollout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadderStep {
    /// The policy to publish at this rung.
    pub policy: DmarcPolicy,
    /// Whether to publish `t=y` alongside it (RFC 9989's replacement for `pct`).
    pub test_mode: bool,
    /// The record to publish.
    pub record_value: String,
    /// Why this is the next step, in one sentence.
    pub rationale: &'static str,
    /// Whether this product will recommend it without aggregate-report evidence.
    pub requires_report_evidence: bool,
}

/// The rungs, in order. `[PRODUCT]` — the ladder is a product decision; only
/// the tag semantics are RFC.
#[must_use]
pub fn policy_ladder(rua: Option<&str>) -> Vec<LadderStep> {
    let rua = rua.map_or_else(String::new, |uri| format!(" rua={uri};"));
    vec![
        LadderStep {
            policy: DmarcPolicy::None,
            test_mode: false,
            record_value: format!("v=DMARC1; p=none;{rua} adkim=r; aspf=r"),
            rationale: "Publish and observe. Nothing is enforced, and reports start arriving.",
            requires_report_evidence: false,
        },
        LadderStep {
            policy: DmarcPolicy::Quarantine,
            test_mode: true,
            record_value: format!("v=DMARC1; p=quarantine; t=y;{rua} adkim=r; aspf=r"),
            rationale: "Quarantine in test mode: receivers report as if enforcing, without acting.",
            requires_report_evidence: true,
        },
        LadderStep {
            policy: DmarcPolicy::Quarantine,
            test_mode: false,
            record_value: format!("v=DMARC1; p=quarantine;{rua} adkim=r; aspf=r"),
            rationale: "Enforce quarantine once every legitimate source aligns in the reports.",
            requires_report_evidence: true,
        },
        LadderStep {
            policy: DmarcPolicy::Reject,
            test_mode: false,
            record_value: format!("v=DMARC1; p=reject; np=reject;{rua} adkim=r; aspf=r"),
            rationale: "Reject. The end state, and the only one that stops spoofing.",
            requires_report_evidence: true,
        },
    ]
}

/// The next rung for a domain, given what it publishes now and whether
/// aggregate-report evidence exists.
///
/// Returns `None` at the top of the ladder. The evidence gate is `[PRODUCT]`:
/// this product will not advise enforcement it cannot see the consequences of.
#[must_use]
pub fn next_ladder_step(
    current: Option<&DmarcRecord>,
    has_report_evidence: bool,
) -> Option<LadderStep> {
    let rua = current
        .and_then(|record| record.aggregate_reports.first())
        .map(|uri| uri.uri.clone());
    let ladder = policy_ladder(rua.as_deref());

    let position = match current {
        None => return ladder.into_iter().next(),
        Some(record) => {
            let policy = record.policy.unwrap_or(DmarcPolicy::None);
            ladder
                .iter()
                .position(|step| step.policy == policy && step.test_mode == record.test_mode)
                .unwrap_or(0)
        }
    };

    let next = ladder.into_iter().nth(position.saturating_add(1))?;
    if next.requires_report_evidence && !has_report_evidence {
        return None;
    }
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: HeuristicOrgDomain = HeuristicOrgDomain;

    #[test]
    fn parses_a_typical_record() {
        let record =
            DmarcRecord::parse("v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=r; aspf=r")
                .unwrap();
        assert_eq!(record.policy, Some(DmarcPolicy::None));
        assert_eq!(record.dkim_alignment, AlignmentMode::Relaxed);
        assert_eq!(record.aggregate_reports.len(), 1);
        assert_eq!(
            record
                .aggregate_reports
                .first()
                .and_then(|uri| uri.domain.clone()),
            Some("example.com".to_owned())
        );
    }

    #[test]
    fn version_must_be_present_and_first() {
        assert_eq!(
            DmarcRecord::parse("p=reject; v=DMARC1").unwrap_err(),
            DmarcParseError::VersionMissingOrNotFirst
        );
        assert_eq!(
            DmarcRecord::parse("p=reject").unwrap_err(),
            DmarcParseError::VersionMissingOrNotFirst
        );
        assert_eq!(
            DmarcRecord::parse("v=DMARC2; p=reject").unwrap_err(),
            DmarcParseError::UnsupportedVersion("DMARC2".to_owned())
        );
    }

    #[test]
    fn table_of_real_records() {
        let cases: &[(&str, bool)] = &[
            ("v=DMARC1; p=none", true),
            ("v=DMARC1; p=quarantine; sp=reject; np=reject", true),
            ("v=DMARC1; p=reject; adkim=s; aspf=s; fo=1", true),
            (
                "v=DMARC1; p=none; rua=mailto:a@b.example,mailto:c@d.example!10m",
                true,
            ),
            ("v=DMARC1; p=none; pct=25", true),
            ("v=DMARC1; p=quarantine; t=y", true),
            ("v=DMARC1; p=none; ri=86400; rf=afrf", true),
            ("v=DMARC1; p=none; psd=y", true),
            ("v=DMARC1; p=sometimes", false),
            ("v=DMARC1; adkim=maybe", false),
            ("v=DMARC1; p", false),
        ];
        for (record, ok) in cases {
            assert_eq!(
                DmarcRecord::parse(record).is_ok(),
                *ok,
                "{record} -> {:?}",
                DmarcRecord::parse(record)
            );
        }
    }

    #[test]
    fn policy_inheritance_follows_np_then_sp_then_p() {
        let full = DmarcRecord::parse("v=DMARC1; p=none; sp=quarantine; np=reject").unwrap();
        assert_eq!(
            full.effective_subdomain_policy(),
            Some(DmarcPolicy::Quarantine)
        );
        assert_eq!(
            full.effective_nonexistent_policy(),
            Some(DmarcPolicy::Reject)
        );

        let partial = DmarcRecord::parse("v=DMARC1; p=none; sp=quarantine").unwrap();
        assert_eq!(
            partial.effective_nonexistent_policy(),
            Some(DmarcPolicy::Quarantine)
        );

        let bare = DmarcRecord::parse("v=DMARC1; p=reject").unwrap();
        assert_eq!(bare.effective_subdomain_policy(), Some(DmarcPolicy::Reject));
        assert_eq!(
            bare.effective_nonexistent_policy(),
            Some(DmarcPolicy::Reject)
        );
    }

    #[test]
    fn pct_is_parsed_and_flagged_rather_than_honoured() {
        let record =
            DmarcRecord::parse("v=DMARC1; p=quarantine; pct=25; rua=mailto:a@example.com").unwrap();
        assert_eq!(record.legacy_pct, Some(25));
        assert!(
            record
                .static_findings()
                .iter()
                .any(|finding| finding.code == FindingCode::DmarcPctTagRemovedIn9989)
        );
    }

    #[test]
    fn alignment_modes() {
        // Strict: identical only.
        assert!(aligned(
            "example.com",
            "example.com",
            AlignmentMode::Strict,
            &ORG
        ));
        assert!(!aligned(
            "mail.example.com",
            "example.com",
            AlignmentMode::Strict,
            &ORG
        ));
        // Relaxed: same organizational domain.
        assert!(aligned(
            "mail.example.com",
            "example.com",
            AlignmentMode::Relaxed,
            &ORG
        ));
        assert!(!aligned(
            "example.net",
            "example.com",
            AlignmentMode::Relaxed,
            &ORG
        ));
        // The two-label-suffix case the heuristic exists for.
        assert!(aligned(
            "mail.example.co.uk",
            "example.co.uk",
            AlignmentMode::Relaxed,
            &ORG
        ));
        assert!(!aligned(
            "other.co.uk",
            "example.co.uk",
            AlignmentMode::Relaxed,
            &ORG
        ));
    }

    #[test]
    fn dmarc_passes_on_either_path_and_fails_on_neither() {
        let record = DmarcRecord::parse("v=DMARC1; p=reject; rua=mailto:a@example.com").unwrap();

        let dkim_only = MessageAuth {
            header_from_domain: "example.com".to_owned(),
            mail_from_domain: Some("bounces.mailer.example".to_owned()),
            spf_result: AuthResult::Pass,
            dkim_signatures: vec![DkimSignatureResult {
                signing_domain: "example.com".to_owned(),
                result: AuthResult::Pass,
            }],
        };
        assert_eq!(evaluate(&record, &dkim_only, &ORG).path, PassingPath::Dkim);

        let spf_only = MessageAuth {
            header_from_domain: "example.com".to_owned(),
            mail_from_domain: Some("mail.example.com".to_owned()),
            spf_result: AuthResult::Pass,
            dkim_signatures: vec![],
        };
        let evaluation = evaluate(&record, &spf_only, &ORG);
        assert_eq!(evaluation.path, PassingPath::Spf);
        assert!(
            evaluation
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::AlignSpfOnly)
        );

        let neither = MessageAuth {
            header_from_domain: "example.com".to_owned(),
            mail_from_domain: Some("bounces.mailer.example".to_owned()),
            spf_result: AuthResult::Pass,
            dkim_signatures: vec![DkimSignatureResult {
                // The Google default-selector case: it verifies, and it is not
                // the operator's domain, so DMARC still fails.
                signing_domain: "example-com.20230601.gappssmtp.com".to_owned(),
                result: AuthResult::Pass,
            }],
        };
        let evaluation = evaluate(&record, &neither, &ORG);
        assert_eq!(evaluation.path, PassingPath::Neither);
        assert!(!evaluation.passed());
        assert!(
            evaluation
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::AlignNoPassingPath)
        );
    }

    #[test]
    fn a_verified_but_unaligned_signature_does_not_pass() {
        let record = DmarcRecord::parse("v=DMARC1; p=reject; adkim=s").unwrap();
        let auth = MessageAuth {
            header_from_domain: "example.com".to_owned(),
            mail_from_domain: None,
            spf_result: AuthResult::None,
            dkim_signatures: vec![DkimSignatureResult {
                signing_domain: "mail.example.com".to_owned(),
                result: AuthResult::Pass,
            }],
        };
        assert_eq!(evaluate(&record, &auth, &ORG).path, PassingPath::Neither);
    }

    // ── Tree walk ───────────────────────────────────────────────────────────

    #[test]
    fn the_walk_finds_a_record_at_the_exact_name() {
        let zone = StaticDmarcZone::new().with(
            "example.com",
            "v=DMARC1; p=reject; rua=mailto:a@example.com; np=reject",
        );
        let result = walk("example.com", NameExistence::Exists, &zone);
        assert_eq!(result.source, PolicySource::Exact);
        assert_eq!(result.policy, Some(DmarcPolicy::Reject));
        assert_eq!(result.org_domain, "example.com");
        assert!(result.queries_used <= TREE_WALK_MAX_QUERIES);
    }

    #[test]
    fn the_walk_inherits_sp_for_an_existing_subdomain() {
        let zone = StaticDmarcZone::new().with(
            "example.com",
            "v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com",
        );
        let result = walk("mail.example.com", NameExistence::Exists, &zone);
        assert_eq!(result.source, PolicySource::SubdomainPolicy);
        assert_eq!(result.policy, Some(DmarcPolicy::Quarantine));
        assert_eq!(result.record_domain.as_deref(), Some("example.com"));
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::DmarcTreeWalkInherited)
        );
    }

    #[test]
    fn the_walk_uses_np_for_a_name_that_does_not_exist() {
        let zone = StaticDmarcZone::new().with(
            "example.com",
            "v=DMARC1; p=none; sp=quarantine; np=reject; rua=mailto:a@example.com",
        );
        let result = walk("nope.example.com", NameExistence::DoesNotExist, &zone);
        assert_eq!(result.source, PolicySource::NonExistentSubdomainPolicy);
        assert_eq!(result.policy, Some(DmarcPolicy::Reject));
    }

    #[test]
    fn the_walk_stops_at_psd_n() {
        let zone = StaticDmarcZone::new().with(
            "brand.example.co.uk",
            "v=DMARC1; p=quarantine; psd=n; rua=mailto:a@brand.example.co.uk",
        );
        let result = walk("mail.brand.example.co.uk", NameExistence::Exists, &zone);
        assert_eq!(result.org_domain, "brand.example.co.uk");
        assert_eq!(result.policy, Some(DmarcPolicy::Quarantine));
    }

    #[test]
    fn the_walk_never_exceeds_eight_queries() {
        // Ten labels, nothing published anywhere.
        let deep = "a.b.c.d.e.f.g.h.example.com";
        let result = walk(deep, NameExistence::Unknown, &StaticDmarcZone::new());
        assert!(
            result.queries_used <= TREE_WALK_MAX_QUERIES,
            "spent {} queries",
            result.queries_used
        );
        assert_eq!(result.source, PolicySource::NoRecord);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::DmarcMissing)
        );
    }

    #[test]
    fn a_malformed_record_is_a_parse_error_not_a_missing_record() {
        let zone = StaticDmarcZone::new().with("example.com", "v=DMARC1; p=sometimes");
        let result = walk("example.com", NameExistence::Exists, &zone);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::DmarcParseError)
        );
    }

    #[test]
    fn the_walk_can_be_driven_by_hand() {
        let mut walk = TreeWalk::start("mail.example.com", NameExistence::Exists);
        let first = walk.pending().expect("a query");
        assert_eq!(first.name, "_dmarc.mail.example.com");
        walk.answer(&[]);
        let second = walk.pending().expect("a second query");
        assert_eq!(second.name, "_dmarc.example.com");
        walk.answer(&["v=DMARC1; p=reject; rua=mailto:a@example.com".to_owned()]);
        let result = walk.finish();
        assert_eq!(result.queries_used, 2);
        assert_eq!(result.policy, Some(DmarcPolicy::Reject));
    }

    // ── External destinations ───────────────────────────────────────────────

    #[test]
    fn external_rua_needs_an_authorisation_record() {
        let record =
            DmarcRecord::parse("v=DMARC1; p=none; rua=mailto:reports@vendor.example").unwrap();

        let unauthorised = check_external_destinations("example.com", &record, &ORG, |_name| false);
        assert_eq!(unauthorised.len(), 1);
        assert_eq!(
            unauthorised.first().map(|finding| finding.code),
            Some(FindingCode::DmarcExternalRuaUnauthorized)
        );

        let authorised = check_external_destinations("example.com", &record, &ORG, |name| {
            name == "example.com._report._dmarc.vendor.example"
        });
        assert!(authorised.is_empty());
    }

    #[test]
    fn a_same_org_rua_needs_no_authorisation() {
        let record =
            DmarcRecord::parse("v=DMARC1; p=none; rua=mailto:dmarc@reports.example.com").unwrap();
        assert!(check_external_destinations("example.com", &record, &ORG, |_| false).is_empty());
    }

    // ── Ladder ──────────────────────────────────────────────────────────────

    #[test]
    fn the_ladder_climbs_none_quarantine_reject() {
        assert_eq!(DmarcPolicy::None.next(), Some(DmarcPolicy::Quarantine));
        assert_eq!(DmarcPolicy::Quarantine.next(), Some(DmarcPolicy::Reject));
        assert_eq!(DmarcPolicy::Reject.next(), None);

        let steps = policy_ladder(Some("mailto:dmarc@example.com"));
        assert_eq!(steps.len(), 4);
        assert_eq!(
            steps.iter().map(|step| step.policy).collect::<Vec<_>>(),
            vec![
                DmarcPolicy::None,
                DmarcPolicy::Quarantine,
                DmarcPolicy::Quarantine,
                DmarcPolicy::Reject
            ]
        );
        assert!(steps.get(1).is_some_and(|step| step.test_mode));
    }

    #[test]
    fn the_ladder_will_not_advance_without_report_evidence() {
        let record = DmarcRecord::parse("v=DMARC1; p=none; rua=mailto:dmarc@example.com").unwrap();
        assert_eq!(next_ladder_step(Some(&record), false), None);

        let next = next_ladder_step(Some(&record), true).expect("a next step");
        assert_eq!(next.policy, DmarcPolicy::Quarantine);
        assert!(next.test_mode);

        // A domain with no record at all is always advised to publish p=none:
        // that step needs no evidence, and without it no evidence ever arrives.
        let first = next_ladder_step(None, false).expect("publish p=none");
        assert_eq!(first.policy, DmarcPolicy::None);
    }

    #[test]
    fn the_top_of_the_ladder_has_no_next_step() {
        let record =
            DmarcRecord::parse("v=DMARC1; p=reject; np=reject; rua=mailto:dmarc@example.com")
                .unwrap();
        assert_eq!(next_ladder_step(Some(&record), true), None);
    }
}
