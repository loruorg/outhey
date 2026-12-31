//! Custom tracking domains: registration, the exact record to publish, DNS
//! verification, continuous re-checking, and certificate status.
//!
//! # Why a workspace needs its own tracking host
//!
//! Every open pixel and click redirect in a message carries a hostname. If that
//! hostname is the instance's own, then recipients of *every* workspace see a
//! domain unrelated to the sender — which is the shape of a phishing link — and
//! one workspace's reputation problem becomes everyone's. A tracking host that
//! is a subdomain of the domain the mail is sent from keeps the link aligned
//! with the `From:` and keeps reputation per tenant. That is why
//! `tracking_domain.domain_id` is `not null` and why an unrelated hostname is
//! refused rather than warned about.
//!
//! # The failure this module exists to name: a proxied CNAME
//!
//! Cloudflare's orange cloud (and every equivalent) terminates the TLS
//! handshake at the provider rather than here. Certificate issuance for the
//! tracking host is triggered *by* that handshake — the bundled proxy asks this
//! instance whether it may issue, at the moment an unknown hostname first
//! connects (`docs/self-host/tls.md`). Proxied, the handshake never reaches us,
//! so issuance never runs, and the operator sees a TLS error whose text says
//! nothing about DNS. [`verify`](TrackingDomainService::verify) detects it and
//! puts the cause in `verification_failure_reason`, in words, with the observed
//! value beside it.
//!
//! Two confidence levels, because the evidence differs (§2.3.4, and the
//! `tracking_domain_proxy_confidence` constraint):
//!
//! - a CNAME to a **known proxy hostname** → `definite`;
//! - an **address-range match** against the bundled, versioned CDN list →
//!   `advisory`. The list ships with the release and can go stale, and a stale
//!   list must produce a question rather than a false failure.
//!
//! # Verification is DNS-only, on purpose
//!
//! design-ops-security.md §10.7.5: *we never fetch a tracking domain to verify
//! it.* Fetching a customer-supplied hostname is a server-side request forgery
//! primitive, and the guarantee that we do not is worth more than the extra
//! signal. So `tracking_domain.verification_token` is minted and stored (it is
//! what a `/.well-known/tp-tracking-verification` responder would compare
//! against, and what the well-known endpoint will use when it is built), but
//! `well_known_verified_at` is never written here and the `well_known` check
//! kind is never recorded by this module.
//!
//! # What this module will not claim
//!
//! `state = 'active'` is unreachable from here, and that is deliberate rather
//! than unfinished. `tracking_domain_active_needs_cert` requires
//! `cert_state in ('issued','renewing')`, and **no certificate issuance runs in
//! this build** — the app-as-TLS-edge path (`public/acme.rs`) is a stub, and
//! under the bundled Caddy profile issuance happens at the proxy, which does
//! not write back here. So DNS verification lands on `dns_ok` and
//! [`certificate`](TrackingDomainService::certificate) says, in one sentence,
//! which subsystem owns the certificate and whether this instance can see it. A
//! verified domain with no certificate serves nothing, and the API must say so
//! rather than imply readiness.

use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::domain as domain_repo;
use tp_db::repo::tracking_domain as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, TrackingDomainId, UserId, WorkspaceId};
use tp_mail::dns::resolver::MultiResolver;

use crate::AppCtx;
use crate::config::AppConfig;
use crate::services::domain::catalogue;

// ═════════════════════════════════════════════════════════════════════════════
// Errors
// ═════════════════════════════════════════════════════════════════════════════

/// Why a tracking-domain operation could not be carried out.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TrackingDomainError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] tp_db::DbError),

    /// No such tracking domain in this workspace.
    #[error("no such tracking domain")]
    NotFound,

    /// The hostname is already registered — possibly by another workspace.
    ///
    /// One ACME certificate exists per hostname, so the uniqueness is
    /// instance-wide. The message must not disclose who holds it.
    #[error("that hostname is already registered on this instance")]
    HostnameTaken,

    /// The tracking host is not a subdomain of a sending domain here.
    #[error("{hostname} is not a subdomain of {domain}")]
    NotSubdomain {
        /// What was asked for.
        hostname: String,
        /// The sending domain it was meant to hang off.
        domain: String,
    },

    /// The named sending domain does not exist in this workspace.
    #[error("no sending domain in this workspace covers {0}")]
    NoSendingDomain(String),

    /// A field failed validation.
    #[error("{message}")]
    Invalid {
        /// JSON pointer fragment, without the leading slash.
        field: &'static str,
        /// What is wrong, in words.
        message: String,
    },

    /// Something still routes links through this host.
    #[error("{mailboxes} mailbox(es) and {campaigns} campaign policy(ies) still use this host")]
    InUse {
        /// Mailboxes attached.
        mailboxes: i64,
        /// Campaign policies naming it.
        campaigns: i64,
    },

    /// `TP_TRACKING_MAX_DOMAINS` is reached.
    #[error("this instance allows at most {0} tracking domains per workspace")]
    LimitReached(u32),

    /// `TP_OFFLINE_MODE` is on, so no DNS query may leave this process.
    #[error("TP_OFFLINE_MODE is on; DNS verification is disabled on this instance")]
    Offline,

    /// No resolver could be constructed or none answered.
    #[error("no DNS resolver is reachable: {0}")]
    ResolverUnavailable(String),
}

// ═════════════════════════════════════════════════════════════════════════════
// Pure helpers
// ═════════════════════════════════════════════════════════════════════════════

/// The longest a DNS name may be, and the table's own upper bound.
const HOSTNAME_MAX: usize = 253;

/// The table's lower bound. `a.io` is four characters.
const HOSTNAME_MIN: usize = 4;

/// Lowercase, strip the trailing root dot, and refuse anything that is not a
/// plausible DNS name.
///
/// Refusing here rather than at the check constraint is what turns a `23514`
/// into a sentence naming the character that is wrong.
pub fn normalise_hostname(raw: &str) -> Result<String, TrackingDomainError> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let invalid = |message: &str| TrackingDomainError::Invalid {
        field: "hostname",
        message: message.to_owned(),
    };

    if host.len() < HOSTNAME_MIN || host.len() > HOSTNAME_MAX {
        return Err(invalid(&format!(
            "a tracking hostname is between {HOSTNAME_MIN} and {HOSTNAME_MAX} characters"
        )));
    }
    if !host.contains('.') {
        return Err(invalid(
            "a tracking hostname is a fully-qualified name, such as links.acme.com",
        ));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(invalid("a tracking host is a name, not an address"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid(
                "each label of a hostname is between 1 and 63 characters",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid(
                "a hostname label may not begin or end with a hyphen",
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid(
                "a hostname may contain only letters, digits, hyphens and dots. \
                 Punycode an internationalised name before adding it.",
            ));
        }
    }
    Ok(host)
}

/// Is `host` a strict subdomain of `domain`?
///
/// Strict on purpose: `acme.com` is not a tracking host for `acme.com`. Serving
/// tracking on the apex would collide with the operator's own website, and the
/// certificate for it is not ours to obtain.
#[must_use]
pub fn is_subdomain_of(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    host.len() > domain.len() && host.ends_with(&format!(".{domain}"))
}

/// The record every tracking host in this instance must point at.
///
/// Derived from `TP_PUBLIC_URL` and nothing else: it is the only URL setting,
/// and the bundled proxy answers on exactly that hostname
/// (`docs/self-host/tls.md`, `deploy/Caddyfile`).
pub fn expected_target(config: &AppConfig) -> Result<String, TrackingDomainError> {
    config
        .public_url
        .host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| TrackingDomainError::Invalid {
            field: "expected_target",
            message: "TP_PUBLIC_URL has no host, so there is no target to publish".to_owned(),
        })
}

/// Which record type an operator must create for `target`.
///
/// A CNAME to the instance's hostname is right whenever there is a hostname to
/// point at; a single-node self-host whose public URL is a bare address gets an
/// `A`/`AAAA` instead, because a CNAME to an address is not a thing.
#[must_use]
pub fn record_type_for(target: &str) -> &'static str {
    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "A",
        Ok(IpAddr::V6(_)) => "AAAA",
        Err(_) => "CNAME",
    }
}

/// Mint a verification value.
///
/// 43 base64url characters over 32 bytes of OS entropy, which sits inside the
/// table's 32–128 window. It is compared, never parsed, so its only job is to
/// be unguessable.
pub fn verification_token() -> Result<String, TrackingDomainError> {
    use base64::Engine as _;
    use rand::TryRngCore as _;

    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| TrackingDomainError::Invalid {
            field: "verification_token",
            message: "the operating system would not supply entropy".to_owned(),
        })?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

// ═════════════════════════════════════════════════════════════════════════════
// The bundled proxy list
// ═════════════════════════════════════════════════════════════════════════════

/// Hostname suffixes and address ranges that mean "this record does not
/// terminate here".
///
/// Bundled and versioned rather than fetched: a verification path that depends
/// on an outbound call to a third party fails in exactly the environments this
/// product is deployed into. [`CDN_LIST_VERSION`] is stored on the row alongside
/// an advisory match, so an operator reading a six-month-old advisory knows
/// which list produced it.
pub mod proxy_list {
    use std::net::IpAddr;

    /// The bundled list's version, stored on `tracking_domain.cdn_list_version`
    /// whenever an address-range match produces an advisory.
    ///
    /// Bump this when the tables below change. It is a date so that a stale
    /// advisory is legible without a changelog.
    pub const CDN_LIST_VERSION: &str = "2026-01";

    /// CNAME targets that are a proxy by construction.
    ///
    /// A match here is `definite`: the answer literally names the provider's
    /// edge, so the record cannot be reaching this instance.
    pub const PROXY_HOSTNAME_SUFFIXES: &[&str] = &[
        "cdn.cloudflare.net",
        "cloudflare.net",
        "cloudflaressl.com",
        "cloudfront.net",
        "akamaiedge.net",
        "akamai.net",
        "edgekey.net",
        "edgesuite.net",
        "fastly.net",
        "fastlylb.net",
        "azureedge.net",
        "azurefd.net",
        "trafficmanager.net",
        "b-cdn.net",
        "cdn77.org",
        "stackpathdns.com",
        "impervadns.net",
        "sucuri.net",
        "vercel-dns.com",
        "netlify.app",
    ];

    /// Address ranges published by proxy operators.
    ///
    /// A match here is `advisory` only. These lists change, this one ships with
    /// the release, and a stale range must produce a question rather than a
    /// false accusation. The label is rendered verbatim to the operator.
    ///
    /// Written as `(network, prefix_len, label)` so the entries stay greppable
    /// against the operators' published lists.
    pub fn ranges() -> Vec<(IpAddr, u8, &'static str)> {
        const CLOUDFLARE: &str = "Cloudflare";
        const FASTLY: &str = "Fastly";
        [
            // Cloudflare, https://www.cloudflare.com/ips-v4
            ("173.245.48.0", 20, CLOUDFLARE),
            ("103.21.244.0", 22, CLOUDFLARE),
            ("103.22.200.0", 22, CLOUDFLARE),
            ("103.31.4.0", 22, CLOUDFLARE),
            ("141.101.64.0", 18, CLOUDFLARE),
            ("108.162.192.0", 18, CLOUDFLARE),
            ("190.93.240.0", 20, CLOUDFLARE),
            ("188.114.96.0", 20, CLOUDFLARE),
            ("197.234.240.0", 22, CLOUDFLARE),
            ("198.41.128.0", 17, CLOUDFLARE),
            ("162.158.0.0", 15, CLOUDFLARE),
            ("104.16.0.0", 13, CLOUDFLARE),
            ("104.24.0.0", 14, CLOUDFLARE),
            ("172.64.0.0", 13, CLOUDFLARE),
            ("131.0.72.0", 22, CLOUDFLARE),
            // Cloudflare, https://www.cloudflare.com/ips-v6
            ("2400:cb00::", 32, CLOUDFLARE),
            ("2606:4700::", 32, CLOUDFLARE),
            ("2803:f800::", 32, CLOUDFLARE),
            ("2405:b500::", 32, CLOUDFLARE),
            ("2405:8100::", 32, CLOUDFLARE),
            ("2a06:98c0::", 29, CLOUDFLARE),
            ("2c0f:f248::", 32, CLOUDFLARE),
            // Fastly, https://api.fastly.com/public-ip-list
            ("151.101.0.0", 16, FASTLY),
            ("199.232.0.0", 16, FASTLY),
            ("2a04:4e40::", 32, FASTLY),
        ]
        .into_iter()
        .filter_map(|(network, prefix, label)| {
            // A literal that does not parse is dropped rather than silently
            // widening the match: a bad entry must never turn into 0.0.0.0/0.
            network.parse::<IpAddr>().ok().map(|ip| (ip, prefix, label))
        })
        .collect()
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Resolution
// ═════════════════════════════════════════════════════════════════════════════

/// One resolver's answer about one tracking host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverView {
    /// Which resolver answered.
    pub resolver: String,
    /// Its CNAME targets, trailing dot stripped and lowercased.
    pub cname_targets: Vec<String>,
    /// The addresses it resolved the host to.
    pub addresses: Vec<IpAddr>,
    /// Why it could not answer. A failure is an answer too: two resolvers
    /// agreeing and one timing out is not the same as three agreeing.
    pub error: Option<String>,
}

/// What [`TrackingDomainService::verify`] asks DNS.
///
/// A trait rather than a concrete resolver so the verdict logic is testable
/// without a network: [`evaluate`] is pure, and this is the only impure edge.
#[async_trait::async_trait]
pub trait TrackingLookup: Send + Sync {
    /// Ask every configured resolver about `host`.
    async fn lookup(&self, host: &str) -> Vec<ResolverView>;
}

/// The production lookup: every configured resolver, asked in parallel.
#[derive(Debug, Clone)]
pub struct MultiResolverLookup {
    resolvers: MultiResolver,
}

impl MultiResolverLookup {
    /// Build from the instance's configured resolvers.
    pub fn from_config(config: &AppConfig) -> Result<Self, TrackingDomainError> {
        let resolvers =
            MultiResolver::build(&config.egress.dns_resolvers, config.egress.dns_timeout)
                .map_err(|error| TrackingDomainError::ResolverUnavailable(error.to_string()))?;
        Ok(Self { resolvers })
    }
}

#[async_trait::async_trait]
impl TrackingLookup for MultiResolverLookup {
    async fn lookup(&self, host: &str) -> Vec<ResolverView> {
        let answers = self
            .resolvers
            .resolvers()
            .iter()
            .map(|resolver| async move {
                let (cname_targets, cname_error) = match resolver.cname(host).await {
                    Ok(targets) => (
                        targets
                            .into_iter()
                            .map(|target| target.trim_end_matches('.').to_ascii_lowercase())
                            .collect(),
                        None,
                    ),
                    Err(error) => (Vec::new(), Some(error.to_string())),
                };
                // The address lookup is what catches the orange cloud: a proxied
                // record usually presents as A records in the provider's range with
                // no CNAME visible at all.
                let (addresses, address_error) = match resolver.lookup_ip(host).await {
                    Ok(addresses) => (addresses, None),
                    Err(error) => (Vec::new(), Some(error.to_string())),
                };
                ResolverView {
                    resolver: resolver.label().to_owned(),
                    cname_targets,
                    addresses,
                    // Only a total failure is an error. A host with A records and
                    // no CNAME answers both questions honestly.
                    error: match (cname_error, address_error) {
                        (Some(cname), Some(address)) => Some(format!("{cname}; {address}")),
                        _ => None,
                    },
                }
            });
        futures::future::join_all(answers).await
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The verdict
// ═════════════════════════════════════════════════════════════════════════════

/// How long until the next automatic re-check, per outcome.
///
/// Fast while the operator is still in the registrar's control panel, slow once
/// the record is stable. A verified host is still re-checked: a tracking record
/// that disappears is a silent outage in every future message.
pub mod cadence {
    /// Not published yet, or still propagating. The operator is watching.
    pub const PENDING_MINUTES: i64 = 2;
    /// Something is wrong in a way that will not fix itself in two minutes.
    pub const PROBLEM_MINUTES: i64 = 15;
    /// Resolving correctly. Re-checked so a withdrawn record is noticed.
    pub const VERIFIED_HOURS: i64 = 6;
}

/// What one verification sweep concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The lifecycle state to store. Never `active`: see the module docs.
    pub state: &'static str,
    /// One sentence for the state chip.
    pub state_reason: Option<String>,
    /// Whether DNS agrees with the expected target on every resolver that
    /// answered.
    pub resolved: bool,
    /// The failure, named, when there is one.
    pub failure_reason: Option<String>,
    /// The `dns_finding_code` this sweep raised.
    pub finding_code: Option<&'static str>,
    /// What was actually seen, for the row and for the operator.
    pub observed_value: Option<String>,
    /// How many resolvers were asked.
    pub resolver_count: i16,
    /// How many agreed with the expected target.
    pub resolver_agreement: i16,
    /// Whether the answer looks like it terminates at a proxy.
    pub proxy_detected: bool,
    /// `definite` | `advisory`.
    pub proxy_confidence: Option<&'static str>,
    /// The proxy hostname or address that was seen.
    pub proxy_observed_value: Option<String>,
    /// The bundled list version, when an advisory match produced this.
    pub cdn_list_version: Option<&'static str>,
    /// How long to wait before looking again.
    pub recheck_in_minutes: i64,
}

/// Turn resolver answers into a verdict.
///
/// Pure: no clock, no socket, no database. The order of the branches is the
/// whole point — a proxied record is reported **as a proxied record** rather
/// than as "CNAME not found", because those two produce completely different
/// support tickets and only one of them names the fix.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one branch per outcome, each with the sentence it renders; splitting \
              them separates a verdict from the words that explain it"
)]
pub fn evaluate(host: &str, expected_target: &str, answers: &[ResolverView]) -> Verdict {
    let expected = expected_target.trim_end_matches('.').to_ascii_lowercase();
    let resolver_count = i16::try_from(answers.len()).unwrap_or(i16::MAX);

    let answered: Vec<&ResolverView> = answers
        .iter()
        .filter(|answer| answer.error.is_none())
        .collect();

    // Nothing answered. That is a fault here, not a finding about the customer,
    // so the state does not move and nothing is blamed on their DNS.
    if answered.is_empty() {
        let detail = answers
            .iter()
            .filter_map(|answer| {
                answer
                    .error
                    .as_ref()
                    .map(|error| format!("{}: {error}", answer.resolver))
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Verdict {
            state: "pending_dns",
            state_reason: Some("No resolver could answer, so nothing was concluded.".to_owned()),
            resolved: false,
            failure_reason: Some(if detail.is_empty() {
                "No DNS resolver is configured on this instance.".to_owned()
            } else {
                format!("No DNS resolver could answer for {host} ({detail}).")
            }),
            finding_code: None,
            observed_value: None,
            resolver_count,
            resolver_agreement: 0,
            proxy_detected: false,
            proxy_confidence: None,
            proxy_observed_value: None,
            cdn_list_version: None,
            recheck_in_minutes: cadence::PROBLEM_MINUTES,
        };
    }

    let agreement = i16::try_from(
        answered
            .iter()
            .filter(|answer| {
                answer
                    .cname_targets
                    .iter()
                    .any(|target| target == &expected)
                    // An A/AAAA self-host publishes the address, not a name.
                    || answer
                        .addresses
                        .iter()
                        .any(|address| address.to_string() == expected)
            })
            .count(),
    )
    .unwrap_or(i16::MAX);
    let answered_count = i16::try_from(answered.len()).unwrap_or(i16::MAX);

    let all_cnames: Vec<String> = {
        let mut seen: Vec<String> = Vec::new();
        for answer in &answered {
            for target in &answer.cname_targets {
                if !seen.iter().any(|existing| existing == target) {
                    seen.push(target.clone());
                }
            }
        }
        seen
    };
    let all_addresses: Vec<IpAddr> = {
        let mut seen: Vec<IpAddr> = Vec::new();
        for answer in &answered {
            for address in &answer.addresses {
                if !seen.contains(address) {
                    seen.push(*address);
                }
            }
        }
        seen
    };

    // The proxy check runs before the "does it point at us" check, and before
    // the "is it published at all" check. An orange-clouded record is published
    // and does not point at us — reporting either of those instead would send
    // the operator to re-type a record that is already correct.
    let ranges = proxy_list::ranges();
    let proxy = catalogue::detect_proxied_tracking_cname(
        host,
        &all_cnames,
        &all_addresses,
        proxy_list::PROXY_HOSTNAME_SUFFIXES,
        &ranges,
    );

    if let Some(finding) = proxy {
        let definite = !finding.advisory;
        let observed = finding
            .data
            .get("cname")
            .or_else(|| finding.data.get("address"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        return Verdict {
            state: "pending_dns",
            state_reason: Some(if definite {
                "The record terminates at a proxy, so this instance never sees the \
                 handshake."
                    .to_owned()
            } else {
                "The record may terminate at a proxy. If it does, this instance never \
                 sees the handshake."
                    .to_owned()
            }),
            resolved: false,
            failure_reason: Some(format!(
                "{} Certificate issuance for a tracking host is triggered by the first \
                 TLS handshake reaching this instance; proxied, that handshake stops at \
                 the provider and no certificate is ever issued. Turn the record to \
                 DNS-only (Cloudflare: the grey cloud).",
                finding.detail
            )),
            finding_code: Some("tracking.cname_proxied"),
            observed_value: observed.clone(),
            resolver_count,
            resolver_agreement: agreement,
            proxy_detected: true,
            proxy_confidence: Some(if definite { "definite" } else { "advisory" }),
            proxy_observed_value: observed,
            cdn_list_version: if definite {
                None
            } else {
                Some(proxy_list::CDN_LIST_VERSION)
            },
            recheck_in_minutes: cadence::PROBLEM_MINUTES,
        };
    }

    // Published nowhere.
    if all_cnames.is_empty() && all_addresses.is_empty() {
        return Verdict {
            state: "pending_dns",
            state_reason: Some("Waiting for the record to appear.".to_owned()),
            resolved: false,
            failure_reason: Some(format!(
                "{host} does not resolve yet. Create the record shown on this domain and \
                 allow for your zone's TTL; nothing is wrong until it has had time to \
                 propagate."
            )),
            finding_code: Some("tracking.cname_missing"),
            observed_value: None,
            resolver_count,
            resolver_agreement: 0,
            proxy_detected: false,
            proxy_confidence: None,
            proxy_observed_value: None,
            cdn_list_version: None,
            recheck_in_minutes: cadence::PENDING_MINUTES,
        };
    }

    let observed = if all_cnames.is_empty() {
        all_addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        all_cnames.join(", ")
    };

    // Published, but somewhere else.
    if agreement == 0 {
        return Verdict {
            state: "pending_dns",
            state_reason: Some("The record points somewhere else.".to_owned()),
            resolved: false,
            failure_reason: Some(format!(
                "{host} resolves to {observed}, not to {expected}. Links on this host will \
                 not reach this instance."
            )),
            finding_code: Some("tracking.cname_missing"),
            observed_value: Some(observed),
            resolver_count,
            resolver_agreement: 0,
            proxy_detected: false,
            proxy_confidence: None,
            proxy_observed_value: None,
            cdn_list_version: None,
            recheck_in_minutes: cadence::PROBLEM_MINUTES,
        };
    }

    // Some resolvers see it and some do not: propagating, which is a normal
    // state and not a failure. Saying "2 of 3 resolvers see it" is the
    // difference between a progress bar and a coin flip.
    if agreement < answered_count {
        return Verdict {
            state: "pending_dns",
            state_reason: Some(format!(
                "Propagating: {agreement} of {answered_count} resolvers see it."
            )),
            resolved: false,
            failure_reason: None,
            finding_code: None,
            observed_value: Some(observed),
            resolver_count,
            resolver_agreement: agreement,
            proxy_detected: false,
            proxy_confidence: None,
            proxy_observed_value: None,
            cdn_list_version: None,
            recheck_in_minutes: cadence::PENDING_MINUTES,
        };
    }

    Verdict {
        state: "dns_ok",
        state_reason: Some(format!(
            "{answered_count} of {answered_count} resolvers see the record. A certificate \
             is required before links on this host work."
        )),
        resolved: true,
        failure_reason: None,
        finding_code: None,
        observed_value: Some(observed),
        resolver_count,
        resolver_agreement: agreement,
        proxy_detected: false,
        proxy_confidence: None,
        proxy_observed_value: None,
        cdn_list_version: None,
        recheck_in_minutes: cadence::VERIFIED_HOURS.saturating_mul(60),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Certificate status
// ═════════════════════════════════════════════════════════════════════════════

/// Which subsystem owns the certificate for a tracking host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateOwner {
    /// This process is the TLS edge and issues via ACME. `TP_ACME_ENABLED`.
    App,
    /// A reverse proxy in front of this process terminates TLS. The bundled
    /// Caddy profile is this case, and it does not report back here.
    Proxy,
}

impl CertificateOwner {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app_acme",
            Self::Proxy => "reverse_proxy",
        }
    }
}

/// Certificate status for one tracking host, as this instance can honestly
/// report it.
#[derive(Debug, Clone)]
pub struct CertificateStatus {
    /// The stored lifecycle state.
    pub state: String,
    /// `acme_http01` | `acme_dns01` | `operator_terminated`.
    pub mode: String,
    /// Who issues it.
    pub owner: CertificateOwner,
    /// When it was issued.
    pub issued_at: Option<DateTime<Utc>>,
    /// When it expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Days remaining, when an expiry is known.
    pub days_remaining: Option<i64>,
    /// The serial.
    pub serial: Option<String>,
    /// The issuer.
    pub issuer: Option<String>,
    /// The last issuance or renewal error.
    pub last_error: Option<serde_json::Value>,
    /// Whether a certificate this instance knows about is currently serving.
    pub serving: bool,
    /// One sentence naming what is true, including when the answer is "this
    /// instance cannot see".
    pub detail: String,
}

impl CertificateStatus {
    /// Build from the stored row and the instance's configuration.
    ///
    /// The `detail` sentence is the load-bearing part. A tracking domain that
    /// resolves but has no certificate serves nothing, and the difference
    /// between "no certificate yet" and "a certificate exists but is issued by
    /// a proxy this process cannot inspect" is the difference between waiting
    /// and filing a ticket.
    #[must_use]
    pub fn new(row: &repo::TrackingDomainRow, config: &AppConfig, now: DateTime<Utc>) -> Self {
        let owner = if config.features.acme_enabled {
            CertificateOwner::App
        } else {
            CertificateOwner::Proxy
        };
        let serving = matches!(row.cert_state.as_str(), "issued" | "renewing");
        let days_remaining = row
            .cert_expires_at
            .map(|expires| (expires - now).num_days());

        let detail = match (owner, row.cert_state.as_str(), row.state.as_str()) {
            (_, "issued" | "renewing", _) => match days_remaining {
                Some(days) if days <= 20 => {
                    format!("A certificate is issued and expires in {days} day(s). Renewal is due.")
                }
                Some(days) => format!("A certificate is issued and expires in {days} day(s)."),
                None => "A certificate is issued.".to_owned(),
            },
            (_, "renewal_failing" | "failed" | "expired", _) => format!(
                "Certificate state is `{}`. Links on this host will show a browser \
                 warning, which is worse than no tracking at all.",
                row.cert_state
            ),
            (_, "issuing", _) => {
                "Issuance is in progress. The first request to a newly verified tracking \
                 host is slow because the certificate is being obtained during the \
                 handshake; this happens once."
                    .to_owned()
            }
            (CertificateOwner::App, _, "pending_dns") => {
                "No certificate. Issuance does not start until DNS verification passes.".to_owned()
            }
            (CertificateOwner::App, _, _) => {
                "No certificate yet. TP_ACME_ENABLED is on, so this instance is the TLS \
                 edge and will obtain one; if this state persists, check that port 80 is \
                 reachable from the internet for the HTTP-01 challenge."
                    .to_owned()
            }
            (CertificateOwner::Proxy, _, _) => {
                "TLS is terminated by a reverse proxy in front of this instance, so the \
                 certificate is issued and renewed there and its state is not visible \
                 here. Under the bundled proxy profile it is obtained on demand at the \
                 first handshake for a DNS-verified host. A proxied CNAME breaks that: \
                 the handshake never reaches this instance and no certificate is issued."
                    .to_owned()
            }
        };

        Self {
            state: row.cert_state.clone(),
            mode: row.cert_mode.clone(),
            owner,
            issued_at: row.cert_issued_at,
            expires_at: row.cert_expires_at,
            days_remaining,
            serial: row.cert_serial.clone(),
            issuer: row.cert_issuer.clone(),
            last_error: row.cert_last_error.clone(),
            serving,
            detail,
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The service
// ═════════════════════════════════════════════════════════════════════════════

/// Registration, verification and status for custom tracking domains.
#[derive(Debug, Clone)]
pub struct TrackingDomainService {
    ctx: AppCtx,
}

/// What [`TrackingDomainService::create`] needs.
#[derive(Debug, Clone)]
pub struct NewTrackingDomainRequest {
    /// The tracking host, as typed.
    pub hostname: String,
    /// Mailboxes to route through it immediately.
    pub mailbox_ids: Vec<MailboxId>,
    /// Who is registering it.
    pub created_by: Option<UserId>,
}

/// A tracking domain and the record an operator has to create for it.
#[derive(Debug, Clone)]
pub struct Registration {
    /// The stored row.
    pub row: repo::TrackingDomainRow,
    /// How many mailboxes were attached.
    pub mailboxes_attached: u64,
}

impl TrackingDomainService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Register a tracking host.
    ///
    /// Refuses a hostname that is not a subdomain of a sending domain in this
    /// workspace. That is not fussiness: an unrelated tracking hostname is the
    /// shape of a phishing link, it cannot be DMARC-aligned with the `From:`,
    /// and it moves reputation off the domain that earns it.
    pub async fn create(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: &NewTrackingDomainRequest,
    ) -> Result<Registration, TrackingDomainError> {
        let hostname = normalise_hostname(&request.hostname)?;
        let target = expected_target(self.ctx.config())?;
        if hostname == target {
            return Err(TrackingDomainError::Invalid {
                field: "hostname",
                message: format!(
                    "{hostname} is this instance's own hostname. A tracking host is a name \
                     the workspace owns, pointed here."
                ),
            });
        }
        let record_type = record_type_for(&target);
        let token = verification_token()?;
        let now = self.ctx.now();

        let mut tx = scope.begin(self.ctx.pool()).await?;

        let limit = self.ctx.config().features.tracking_max_domains;
        if limit > 0 {
            let live = repo::count_live(&mut tx, workspace).await?;
            if live >= i64::from(limit) {
                return Err(TrackingDomainError::LimitReached(limit));
            }
        }

        // The sending domain this host hangs off. `tracking_domain.domain_id`
        // is not null, so this is a structural requirement and not a lint.
        let domain = self
            .sending_domain_for(&mut tx, workspace, &hostname)
            .await?;

        // A mailbox may only be attached if it sends from that same domain.
        // Naming the offenders is what makes the error actionable.
        let strays =
            repo::mailboxes_off_domain(&mut tx, workspace, domain.id, &request.mailbox_ids).await?;
        if let Some(first) = strays.first() {
            return Err(TrackingDomainError::Invalid {
                field: "mailbox_ids",
                message: format!(
                    "{} of the mailboxes named do not send from {}: {}. A tracking host \
                     must be a subdomain of the domain the mailbox sends from.",
                    strays.len(),
                    domain.domain,
                    if strays.len() == 1 {
                        first.clone()
                    } else {
                        strays.join(", ")
                    }
                ),
            });
        }

        let row = match repo::insert(
            &mut tx,
            &repo::NewTrackingDomain {
                id: TrackingDomainId::new(),
                workspace_id: workspace,
                domain_id: domain.id,
                hostname: hostname.clone(),
                record_type: record_type.to_owned(),
                expected_target: target,
                verification_token: token,
                // The row's default. Which subsystem actually issues is a
                // property of the deployment, reported by `certificate`, not a
                // claim made at registration time.
                cert_mode: "acme_http01".to_owned(),
                next_check_at: now,
                created_by: request.created_by,
            },
        )
        .await
        {
            Ok(row) => row,
            // `tracking_domain_hostname_uk` is instance-wide on purpose: one
            // certificate exists per hostname. The 409 must not say who holds
            // it.
            Err(tp_db::DbError::Conflict { .. }) => {
                return Err(TrackingDomainError::HostnameTaken);
            }
            Err(error) => return Err(error.into()),
        };

        let mailboxes_attached =
            repo::attach_mailboxes(&mut tx, workspace, row.id, &request.mailbox_ids).await?;

        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(Registration {
            row,
            mailboxes_attached,
        })
    }

    /// The sending domain a tracking host must hang off.
    ///
    /// Walks the labels from the left, so `links.mail.acme.com` matches
    /// `mail.acme.com` if that is the registered sending domain and
    /// `acme.com` otherwise.
    async fn sending_domain_for(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        hostname: &str,
    ) -> Result<domain_repo::DomainRow, TrackingDomainError> {
        let mut candidate = hostname;
        while let Some((_, parent)) = candidate.split_once('.') {
            if parent.contains('.')
                && let Some(row) = domain_repo::find_by_name(&mut *conn, workspace, parent).await?
                && is_subdomain_of(hostname, &row.domain)
            {
                return Ok(row);
            }
            candidate = parent;
        }
        Err(TrackingDomainError::NoSendingDomain(hostname.to_owned()))
    }

    /// A page of tracking domains.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &repo::TrackingDomainFilter,
    ) -> Result<Vec<repo::TrackingDomainRow>, TrackingDomainError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = repo::list(&mut conn, workspace, filter).await?;
        Ok(rows)
    }

    /// One tracking domain.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: TrackingDomainId,
    ) -> Result<repo::TrackingDomainRow, TrackingDomainError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        repo::find(&mut conn, workspace, id)
            .await?
            .ok_or(TrackingDomainError::NotFound)
    }

    /// The check history for one tracking domain.
    pub async fn checks(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: TrackingDomainId,
        filter: &repo::CheckFilter,
    ) -> Result<Vec<repo::TrackingDomainCheckRow>, TrackingDomainError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        // Reading the parent first turns "no such domain" into a 404 rather
        // than an empty page on somebody else's id.
        repo::find(&mut conn, workspace, id)
            .await?
            .ok_or(TrackingDomainError::NotFound)?;
        let rows = repo::list_checks(&mut conn, workspace, id, filter).await?;
        Ok(rows)
    }

    /// Certificate status for one tracking domain.
    pub async fn certificate(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: TrackingDomainId,
    ) -> Result<CertificateStatus, TrackingDomainError> {
        let row = self.get(scope, workspace, id).await?;
        Ok(CertificateStatus::new(
            &row,
            self.ctx.config(),
            self.ctx.now(),
        ))
    }

    /// Retire a tracking host.
    ///
    /// Refuses while anything still routes links through it. Both foreign keys
    /// are `on delete set null`, so deleting anyway would silently turn
    /// tracking off underneath a running campaign.
    pub async fn delete(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: TrackingDomainId,
    ) -> Result<(), TrackingDomainError> {
        let now = self.ctx.now();
        let mut tx = scope.begin(self.ctx.pool()).await?;
        repo::find(&mut tx, workspace, id)
            .await?
            .ok_or(TrackingDomainError::NotFound)?;
        let counts = repo::attachment_counts(&mut tx, workspace, id).await?;
        if counts.any() {
            return Err(TrackingDomainError::InUse {
                mailboxes: counts.mailboxes,
                campaigns: counts.campaign_policies,
            });
        }
        if !repo::soft_delete(&mut tx, workspace, id, now).await? {
            return Err(TrackingDomainError::NotFound);
        }
        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(())
    }

    /// Verify one tracking host now.
    ///
    /// DNS only (design-ops-security.md §10.7.5). Records the observation in
    /// `tracking_domain_check` whatever the outcome, so an operator can see
    /// that it *was* checked and what was seen, rather than only the current
    /// verdict.
    pub async fn verify(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: TrackingDomainId,
        lookup: &dyn TrackingLookup,
    ) -> Result<repo::TrackingDomainRow, TrackingDomainError> {
        if self.ctx.config().egress.offline_mode {
            return Err(TrackingDomainError::Offline);
        }
        let row = self.get(scope, workspace, id).await?;

        let began = std::time::Instant::now();
        let answers = lookup.lookup(&row.hostname).await;
        let latency = i32::try_from(began.elapsed().as_millis()).unwrap_or(i32::MAX);
        let verdict = evaluate(&row.hostname, &row.expected_target, &answers);

        let now = self.ctx.now();
        let mut tx = scope.begin(self.ctx.pool()).await?;

        repo::insert_check(
            &mut tx,
            &repo::NewTrackingDomainCheck {
                id: repo::TrackingDomainCheckId::new(),
                workspace_id: workspace,
                tracking_domain_id: id,
                kind: "cname".to_owned(),
                ok: verdict.resolved,
                observed_value: verdict.observed_value.clone(),
                resolver_count: verdict.resolver_count,
                resolver_agreement: verdict.resolver_agreement,
                http_status: None,
                latency_ms: Some(latency),
                finding_code: verdict.finding_code.map(str::to_owned),
                error: verdict.failure_reason.clone(),
                checked_at: now,
            },
        )
        .await?;

        // Never demote a host that is already serving on the strength of one
        // sweep: `issuing_cert` and above are owned by the certificate
        // lifecycle, and a transient resolver blip must not roll them back.
        let state = if matches!(
            row.state.as_str(),
            "issuing_cert" | "active" | "renewing" | "renewal_failing"
        ) && !verdict.resolved
        {
            row.state.clone()
        } else {
            verdict.state.to_owned()
        };

        let updated = repo::record_verification(
            &mut tx,
            workspace,
            id,
            &repo::VerificationOutcome {
                state,
                state_reason: verdict.state_reason.clone(),
                dns_verified_at: if verdict.resolved {
                    Some(now)
                } else {
                    row.dns_verified_at
                },
                last_verify_attempt_at: now,
                verification_failure_reason: verdict.failure_reason.clone(),
                proxy_detected: verdict.proxy_detected,
                proxy_confidence: verdict.proxy_confidence.map(str::to_owned),
                proxy_observed_value: verdict.proxy_observed_value.clone(),
                cdn_list_version: verdict.cdn_list_version.map(str::to_owned),
                next_check_at: now + Duration::minutes(verdict.recheck_in_minutes),
            },
        )
        .await?
        .ok_or(TrackingDomainError::NotFound)?;

        tx.commit().await.map_err(tp_db::DbError::from)?;
        Ok(updated)
    }

    /// Re-check every tracking domain whose next check is due.
    ///
    /// This is the continuous half of the feature: a record that is withdrawn
    /// or orange-clouded six weeks after it was verified is a silent outage in
    /// every message sent afterwards, and nobody re-presses a verify button.
    ///
    /// **Not yet driven by a scheduler tick** — `scheduler_tick` has no row for
    /// it, and adding one is a migration this package does not own. Call it
    /// from a tick handler, or from `outhey doctor`, and it does the work.
    pub async fn run_due_checks(
        &self,
        lookup: &dyn TrackingLookup,
        limit: i64,
    ) -> Result<DueSweepReport, TrackingDomainError> {
        if self.ctx.config().egress.offline_mode {
            return Err(TrackingDomainError::Offline);
        }
        let now = self.ctx.now();
        let system = WorkspaceScope::system();
        let due = {
            let mut conn = system.acquire(self.ctx.pool()).await?;
            repo::due_for_check(&mut conn, now, limit).await?
        };

        let mut report = DueSweepReport::default();
        for row in due {
            // Re-scoped per row: the sweep reads ids instance-wide and then
            // acts inside one tenant at a time, so every write runs under the
            // policies for the workspace it belongs to.
            let scope = WorkspaceScope::system_for(row.workspace_id);
            match self.verify(&scope, row.workspace_id, row.id, lookup).await {
                Ok(updated) => {
                    report.checked = report.checked.saturating_add(1);
                    if updated.proxy_detected {
                        report.proxied = report.proxied.saturating_add(1);
                    } else if updated.dns_verified_at.is_some() && updated.state == "dns_ok" {
                        report.resolving = report.resolving.saturating_add(1);
                    }
                }
                Err(error) => {
                    report.failed = report.failed.saturating_add(1);
                    tracing::warn!(
                        tracking_domain = %row.id,
                        %error,
                        "a tracking-domain re-check could not be completed"
                    );
                }
            }
        }
        Ok(report)
    }
}

/// What one pass of [`TrackingDomainService::run_due_checks`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DueSweepReport {
    /// Rows re-checked.
    pub checked: u64,
    /// Rows whose record now resolves here.
    pub resolving: u64,
    /// Rows whose record looks proxied.
    pub proxied: u64,
    /// Rows the sweep could not check at all.
    pub failed: u64,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn answer(resolver: &str, cnames: &[&str], addresses: &[&str]) -> ResolverView {
        ResolverView {
            resolver: resolver.to_owned(),
            cname_targets: cnames.iter().map(|value| (*value).to_owned()).collect(),
            addresses: addresses
                .iter()
                .filter_map(|value| value.parse().ok())
                .collect(),
            error: None,
        }
    }

    // ── hostname validation ─────────────────────────────────────────────────

    #[test]
    fn a_hostname_is_lowercased_and_stripped_of_its_root_dot() {
        assert_eq!(
            normalise_hostname("  Links.Acme.COM. ").unwrap(),
            "links.acme.com"
        );
    }

    #[test]
    fn an_address_is_not_a_tracking_host() {
        assert!(normalise_hostname("203.0.113.10").is_err());
    }

    #[test]
    fn an_internationalised_name_is_refused_with_the_fix_in_the_message() {
        let error = normalise_hostname("links.äcme.com").unwrap_err();
        assert!(
            error.to_string().contains("Punycode"),
            "the message must name the fix: {error}"
        );
    }

    #[test]
    fn a_hostname_label_may_not_be_empty_or_hyphen_terminated() {
        assert!(normalise_hostname("links..acme.com").is_err());
        assert!(normalise_hostname("links-.acme.com").is_err());
    }

    // ── the subdomain rule ──────────────────────────────────────────────────

    #[test]
    fn the_apex_is_not_a_subdomain_of_itself() {
        assert!(!is_subdomain_of("acme.com", "acme.com"));
        assert!(is_subdomain_of("links.acme.com", "acme.com"));
    }

    #[test]
    fn a_suffix_match_is_not_a_subdomain_match() {
        // The bug this guards: `notacme.com` ends with `acme.com`.
        assert!(!is_subdomain_of("links.notacme.com", "acme.com"));
    }

    // ── the record to publish ───────────────────────────────────────────────

    #[test]
    fn a_named_instance_gets_a_cname_and_a_bare_address_gets_an_a_record() {
        assert_eq!(record_type_for("outbound.example.com"), "CNAME");
        assert_eq!(record_type_for("203.0.113.10"), "A");
        assert_eq!(record_type_for("2001:db8::1"), "AAAA");
    }

    #[test]
    fn a_verification_token_fits_the_tables_length_window() {
        let token = verification_token().unwrap();
        assert!(
            (32..=128).contains(&token.len()),
            "the check constraint is 32–128, got {}",
            token.len()
        );
        assert_ne!(token, verification_token().unwrap());
    }

    // ── the verdict ─────────────────────────────────────────────────────────

    #[test]
    fn full_agreement_on_the_expected_target_verifies() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[
                answer("system", &["outbound.example.com"], &["203.0.113.10"]),
                answer("1.1.1.1", &["outbound.example.com"], &["203.0.113.10"]),
            ],
        );
        assert!(verdict.resolved);
        assert_eq!(verdict.state, "dns_ok");
        assert!(!verdict.proxy_detected);
        assert_eq!(verdict.resolver_agreement, 2);
        // It resolves, and it still serves nothing without a certificate. The
        // state sentence has to say so.
        assert!(
            verdict
                .state_reason
                .as_deref()
                .unwrap_or_default()
                .contains("certificate"),
            "a verified host with no certificate serves nothing; say it"
        );
    }

    #[test]
    fn partial_agreement_is_propagation_and_not_a_failure() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[
                answer("system", &["outbound.example.com"], &[]),
                answer("1.1.1.1", &[], &[]),
            ],
        );
        assert!(!verdict.resolved);
        assert!(
            verdict.failure_reason.is_none(),
            "propagation is not a fault"
        );
        assert!(
            verdict
                .state_reason
                .as_deref()
                .unwrap_or_default()
                .contains("1 of 2"),
            "say which resolvers see it: {:?}",
            verdict.state_reason
        );
    }

    #[test]
    fn an_absent_record_is_reported_as_absent_and_re_checked_quickly() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &[], &[])],
        );
        assert_eq!(verdict.finding_code, Some("tracking.cname_missing"));
        assert_eq!(verdict.recheck_in_minutes, cadence::PENDING_MINUTES);
    }

    #[test]
    fn a_record_pointing_elsewhere_names_what_it_points_at() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &["someone.else.example"], &[])],
        );
        assert!(!verdict.resolved);
        let reason = verdict.failure_reason.unwrap_or_default();
        assert!(reason.contains("someone.else.example"), "{reason}");
        assert!(reason.contains("outbound.example.com"), "{reason}");
    }

    // ── the proxied CNAME: the ticket-generating failure ─────────────────────

    #[test]
    fn a_cname_to_a_known_proxy_hostname_is_definite() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &["acme.com.cdn.cloudflare.net"], &[])],
        );
        assert!(verdict.proxy_detected);
        assert_eq!(verdict.proxy_confidence, Some("definite"));
        assert_eq!(verdict.finding_code, Some("tracking.cname_proxied"));
        // A definite match is not the bundled range list, so no version is
        // stamped: the constraint pairs the version with the advisory.
        assert_eq!(verdict.cdn_list_version, None);
    }

    #[test]
    fn the_orange_cloud_presents_as_an_address_range_match_and_is_advisory() {
        // Cloudflare's proxy hides the CNAME and answers with its own A
        // records. This is the shape the real failure arrives in.
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &[], &["104.16.0.1"])],
        );
        assert!(verdict.proxy_detected);
        assert_eq!(verdict.proxy_confidence, Some("advisory"));
        assert_eq!(
            verdict.cdn_list_version,
            Some(proxy_list::CDN_LIST_VERSION),
            "an advisory must record which bundled list produced it"
        );
    }

    #[test]
    fn the_proxy_failure_names_the_mechanism_and_the_fix() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &[], &["104.16.0.1"])],
        );
        let reason = verdict.failure_reason.unwrap_or_default();
        assert!(reason.contains("handshake"), "{reason}");
        assert!(reason.contains("DNS-only"), "{reason}");
    }

    #[test]
    fn a_proxied_record_is_never_reported_as_a_missing_record() {
        // The whole reason the proxy branch runs first. Reported as "missing",
        // the operator re-types a record that is already correct.
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[answer("system", &[], &["104.16.0.1"])],
        );
        assert_eq!(verdict.finding_code, Some("tracking.cname_proxied"));
    }

    #[test]
    fn the_proxy_confidence_pair_always_satisfies_the_table_constraint() {
        // `tracking_domain_proxy_confidence`: proxy_detected = (confidence is
        // not null). A verdict that violates it is a 23514 at runtime.
        for verdict in [
            evaluate(
                "links.acme.com",
                "outbound.example.com",
                &[answer("system", &["outbound.example.com"], &[])],
            ),
            evaluate(
                "links.acme.com",
                "outbound.example.com",
                &[answer("system", &[], &[])],
            ),
            evaluate(
                "links.acme.com",
                "outbound.example.com",
                &[answer("system", &[], &["104.16.0.1"])],
            ),
            evaluate("links.acme.com", "outbound.example.com", &[]),
        ] {
            assert_eq!(
                verdict.proxy_detected,
                verdict.proxy_confidence.is_some(),
                "{verdict:?}"
            );
        }
    }

    #[test]
    fn no_resolver_answering_blames_nobody() {
        let verdict = evaluate(
            "links.acme.com",
            "outbound.example.com",
            &[ResolverView {
                resolver: "system".to_owned(),
                cname_targets: Vec::new(),
                addresses: Vec::new(),
                error: Some("timed out".to_owned()),
            }],
        );
        assert!(!verdict.resolved);
        assert_eq!(
            verdict.finding_code, None,
            "our outage is not their finding"
        );
        assert_eq!(verdict.resolver_agreement, 0);
    }

    #[test]
    fn a_verdict_never_claims_active() {
        // `tracking_domain_active_needs_cert` forbids it without an issued
        // certificate, and nothing in this build issues one.
        for verdict in [
            evaluate(
                "links.acme.com",
                "outbound.example.com",
                &[answer("system", &["outbound.example.com"], &[])],
            ),
            evaluate("links.acme.com", "outbound.example.com", &[]),
        ] {
            assert_ne!(verdict.state, "active");
        }
    }

    // ── the bundled list ────────────────────────────────────────────────────

    #[test]
    fn every_bundled_range_parses() {
        let ranges = proxy_list::ranges();
        assert_eq!(
            ranges.len(),
            25,
            "a dropped literal silently narrows the list"
        );
        for (_, prefix, label) in ranges {
            assert!(prefix > 0, "a zero prefix would match the whole internet");
            assert!(!label.is_empty());
        }
    }
}
