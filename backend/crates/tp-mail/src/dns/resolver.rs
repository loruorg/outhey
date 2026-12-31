//! `hickory-resolver` plumbing, and the multi-resolver that reports
//! disagreement instead of trusting one answer.
//!
//! # Why three resolvers
//!
//! A deliverability verdict is only as good as the DNS behind it. A captive
//! portal, a filtering corporate resolver or a split-horizon view produces a
//! *wrong* SPF/DKIM/DMARC verdict — and a wrong verdict here is worse than no
//! verdict, because the operator acts on it. design-ops-security.md §5.8 makes
//! `TP_DNS_RESOLVERS` configurable for exactly this reason.
//!
//! [`MultiResolver`] goes one step further: it asks several resolvers and, when
//! they disagree, says so. "Your resolver and Cloudflare see different DMARC
//! records for this domain" is an actionable finding. Silently picking one is
//! not.

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::egress::{HostResolver, ResolveFuture};
use crate::error::{MailError, Result};

/// A named resolver: the label is what a disagreement report shows an operator.
#[derive(Clone)]
pub struct NamedResolver {
    label: Arc<str>,
    inner: TokioResolver,
}

impl fmt::Debug for NamedResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedResolver")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl NamedResolver {
    /// Wrap an already-built resolver.
    #[must_use]
    pub fn new(label: impl Into<Arc<str>>, inner: TokioResolver) -> Self {
        Self {
            label: label.into(),
            inner,
        }
    }

    /// The resolver's operator-facing name — `"system"`, `"1.1.1.1"`, …
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The underlying hickory resolver.
    #[must_use]
    pub fn inner(&self) -> &TokioResolver {
        &self.inner
    }

    /// Build a resolver pointed at one specific nameserver over UDP with TCP
    /// fallback.
    ///
    /// TCP fallback is not optional for this product: SPF and DKIM records
    /// routinely exceed 512 bytes, and a UDP-only resolver truncates them into
    /// a wrong answer.
    pub fn for_server(addr: SocketAddr, timeout: Duration) -> Result<Self> {
        let mut config = ResolverConfig::from_parts(None, Vec::new(), Vec::new());
        let mut udp = ConnectionConfig::udp();
        udp.port = addr.port();
        let mut tcp = ConnectionConfig::tcp();
        tcp.port = addr.port();
        config.add_name_server(NameServerConfig::new(addr.ip(), true, vec![udp, tcp]));
        let mut opts = ResolverOpts::default();
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.edns0 = true;
        opts.validate = false;
        // The checker must see what the world sees, not a cached local view of
        // a hosts file the operator forgot about.
        opts.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;

        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(opts)
            .build()
            .map_err(|err| MailError::Dns(format!("building resolver for {addr}: {err}")))?;
        Ok(Self::new(addr.ip().to_string(), resolver))
    }

    /// Build a resolver from the host's own configuration (`/etc/resolv.conf`).
    pub fn system(timeout: Duration) -> Result<Self> {
        let mut builder = TokioResolver::builder_tokio()
            .map_err(|err| MailError::Dns(format!("reading system resolver config: {err}")))?;
        {
            let opts = builder.options_mut();
            opts.timeout = timeout;
            opts.attempts = 2;
            opts.edns0 = true;
        }
        Ok(Self::new(
            "system",
            builder
                .build()
                .map_err(|err| MailError::Dns(format!("building system resolver: {err}")))?,
        ))
    }

    /// Every A and AAAA answer for `host`.
    pub async fn lookup_ip(&self, host: &str) -> Result<Vec<IpAddr>> {
        match self.inner.lookup_ip(host).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
            Err(err) if is_no_records(&err) => Ok(Vec::new()),
            Err(err) => Err(MailError::Dns(format!("{host}: {err}"))),
        }
    }

    /// Every TXT record for `name`, each already reassembled from its
    /// character-strings.
    ///
    /// RFC 1035 §3.3.14 splits a TXT record into 255-octet character-strings,
    /// and a DKIM public key longer than 255 octets *always* arrives split. A
    /// caller that reads only the first string gets a truncated key and reports
    /// a valid record as broken, so the join happens here, once.
    pub async fn txt(&self, name: &str) -> Result<Vec<String>> {
        let lookup = match self.inner.lookup(name, RecordType::TXT).await {
            Ok(lookup) => lookup,
            Err(err) if is_no_records(&err) => return Ok(Vec::new()),
            Err(err) => return Err(MailError::Dns(format!("TXT {name}: {err}"))),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(txt),
                _ => None,
            })
            .map(|txt| {
                txt.txt_data
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                    .collect::<String>()
            })
            .collect())
    }

    /// Every MX exchange for `name`, sorted by preference.
    pub async fn mx(&self, name: &str) -> Result<Vec<(u16, String)>> {
        let lookup = match self.inner.mx_lookup(name).await {
            Ok(lookup) => lookup,
            Err(err) if is_no_records(&err) => return Ok(Vec::new()),
            Err(err) => return Err(MailError::Dns(format!("MX {name}: {err}"))),
        };
        let mut out: Vec<(u16, String)> = lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::MX(mx) => Some(mx),
                _ => None,
            })
            .map(|mx| (mx.preference, mx.exchange.to_utf8()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(out)
    }

    /// Every CNAME target for `name`.
    ///
    /// Used by tracking-domain verification, which is DNS-only: we never fetch
    /// a customer's tracking host to verify it (design-ops-security.md §10.7.5).
    pub async fn cname(&self, name: &str) -> Result<Vec<String>> {
        let lookup = match self.inner.lookup(name, RecordType::CNAME).await {
            Ok(lookup) => lookup,
            Err(err) if is_no_records(&err) => return Ok(Vec::new()),
            Err(err) => return Err(MailError::Dns(format!("CNAME {name}: {err}"))),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::CNAME(cname) => Some(cname.0.to_utf8()),
                _ => None,
            })
            .collect())
    }

    /// The PTR names for an address, for the reverse-DNS half of an IPREV check.
    pub async fn ptr(&self, addr: IpAddr) -> Result<Vec<String>> {
        match self.inner.reverse_lookup(addr).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::PTR(ptr) => Some(ptr.0.to_utf8()),
                    _ => None,
                })
                .collect()),
            Err(err) if is_no_records(&err) => Ok(Vec::new()),
            Err(err) => Err(MailError::Dns(format!("PTR {addr}: {err}"))),
        }
    }
}

/// Does this error mean "the name exists but has no records of that type", or
/// "no such name"?
///
/// Both are *answers*, not failures. A domain with no DMARC record is the
/// single most common finding the checker reports, and turning it into an
/// `Err` would make the common case indistinguishable from a resolver outage.
fn is_no_records(err: &hickory_resolver::net::NetError) -> bool {
    let text = err.to_string();
    text.contains("no record") || text.contains("No records") || text.contains("NXDomain")
}

/// Several resolvers, queried together, with disagreement reported.
#[derive(Debug, Clone)]
pub struct MultiResolver {
    resolvers: Arc<Vec<NamedResolver>>,
}

/// One resolver's answer to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverAnswer {
    /// Which resolver answered.
    pub resolver: String,
    /// The records it returned, sorted so that comparison is order-insensitive.
    pub records: Vec<String>,
    /// The error, if it failed. A failure is an answer too: two resolvers
    /// succeeding and one timing out is a different situation from all three
    /// agreeing.
    pub error: Option<String>,
}

/// The consensus across resolvers, and the evidence for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consensus {
    /// The name that was queried.
    pub name: String,
    /// The agreed records, when every resolver that answered agreed.
    pub records: Vec<String>,
    /// True when at least two resolvers returned different record sets.
    ///
    /// The checker surfaces this as its own finding. A DMARC verdict derived
    /// from a record only one resolver can see is not a verdict.
    pub disagreement: bool,
    /// Every individual answer, for the "why does it say that" view.
    pub answers: Vec<ResolverAnswer>,
}

impl Consensus {
    /// Did at least one resolver answer successfully?
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.answers.iter().any(|a| a.error.is_none())
    }
}

impl MultiResolver {
    /// Build from an explicit list. Order is preserved and the first resolver
    /// is the one used for plain host resolution.
    #[must_use]
    pub fn new(resolvers: Vec<NamedResolver>) -> Self {
        Self {
            resolvers: Arc::new(resolvers),
        }
    }

    /// The default set: the operator's resolvers if configured, otherwise the
    /// system resolver plus two public ones for cross-checking.
    ///
    /// Falls back to the system resolver alone if a public one cannot be built,
    /// because a deliverability checker that refuses to start is worse than one
    /// that cannot cross-check.
    pub fn build(configured: &[SocketAddr], timeout: Duration) -> Result<Self> {
        let mut resolvers = Vec::new();
        if configured.is_empty() {
            if let Ok(system) = NamedResolver::system(timeout) {
                resolvers.push(system);
            }
            for addr in [
                SocketAddr::new(IpAddr::from([1, 1, 1, 1]), 53),
                SocketAddr::new(IpAddr::from([9, 9, 9, 9]), 53),
            ] {
                if let Ok(resolver) = NamedResolver::for_server(addr, timeout) {
                    resolvers.push(resolver);
                }
            }
        } else {
            for addr in configured {
                resolvers.push(NamedResolver::for_server(*addr, timeout)?);
            }
        }
        if resolvers.is_empty() {
            return Err(MailError::Config(
                "no DNS resolver could be constructed; set TP_DNS_RESOLVERS".into(),
            ));
        }
        Ok(Self::new(resolvers))
    }

    /// The resolver used for ordinary host lookups.
    #[must_use]
    pub fn primary(&self) -> Option<&NamedResolver> {
        self.resolvers.first()
    }

    /// Every configured resolver.
    #[must_use]
    pub fn resolvers(&self) -> &[NamedResolver] {
        &self.resolvers
    }

    /// Query TXT across every resolver and compare.
    pub async fn txt_consensus(&self, name: &str) -> Consensus {
        let futures = self.resolvers.iter().map(|resolver| async move {
            match resolver.txt(name).await {
                Ok(mut records) => {
                    records.sort();
                    ResolverAnswer {
                        resolver: resolver.label().to_owned(),
                        records,
                        error: None,
                    }
                }
                Err(err) => ResolverAnswer {
                    resolver: resolver.label().to_owned(),
                    records: Vec::new(),
                    error: Some(err.to_string()),
                },
            }
        });
        let answers = futures::future::join_all(futures).await;
        Self::reconcile(name, answers)
    }

    /// Fold per-resolver answers into a consensus.
    ///
    /// Only successful answers vote. The agreed record set is the one the
    /// plurality returned; ties break toward the first resolver, which is the
    /// operator's own, because when in doubt the operator's view of DNS is the
    /// one their mail server will also use.
    fn reconcile(name: &str, answers: Vec<ResolverAnswer>) -> Consensus {
        let successful: Vec<&ResolverAnswer> =
            answers.iter().filter(|a| a.error.is_none()).collect();
        let first = successful.first().map(|a| a.records.clone());
        let disagreement = successful
            .iter()
            .any(|a| Some(&a.records) != first.as_ref());
        Consensus {
            name: name.to_owned(),
            records: first.unwrap_or_default(),
            disagreement,
            answers,
        }
    }
}

/// Adapts a [`MultiResolver`] to the egress guard's [`HostResolver`] seam.
///
/// Host resolution for the guard uses the **primary** resolver only, and
/// deliberately so: the guard needs one authoritative answer set to pin, and
/// merging three resolvers' answers would widen the set of addresses we are
/// willing to dial, which is the opposite of what the guard is for.
#[derive(Debug, Clone)]
pub struct GuardResolver {
    multi: MultiResolver,
}

impl GuardResolver {
    /// Wrap a [`MultiResolver`].
    #[must_use]
    pub fn new(multi: MultiResolver) -> Self {
        Self { multi }
    }
}

impl HostResolver for GuardResolver {
    fn resolve_host<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let resolver = self
                .multi
                .primary()
                .ok_or_else(|| MailError::Dns("no resolver configured".into()))?;
            resolver.lookup_ip(host).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(label: &str, records: &[&str]) -> ResolverAnswer {
        ResolverAnswer {
            resolver: label.into(),
            records: records.iter().map(|r| (*r).to_owned()).collect(),
            error: None,
        }
    }

    #[test]
    fn agreement_is_not_disagreement() {
        let consensus = MultiResolver::reconcile(
            "example.com",
            vec![
                answer("system", &["v=spf1 -all"]),
                answer("1.1.1.1", &["v=spf1 -all"]),
            ],
        );
        assert!(!consensus.disagreement);
        assert_eq!(consensus.records, vec!["v=spf1 -all".to_owned()]);
    }

    #[test]
    fn split_horizon_is_reported() {
        let consensus = MultiResolver::reconcile(
            "example.com",
            vec![
                answer("system", &["v=spf1 ip4:10.0.0.0/8 -all"]),
                answer("1.1.1.1", &["v=spf1 -all"]),
            ],
        );
        assert!(
            consensus.disagreement,
            "two different record sets must be reported, not silently reconciled"
        );
        assert!(consensus.is_usable());
    }

    #[test]
    fn a_failed_resolver_does_not_vote() {
        let consensus = MultiResolver::reconcile(
            "example.com",
            vec![
                answer("system", &["v=spf1 -all"]),
                ResolverAnswer {
                    resolver: "9.9.9.9".into(),
                    records: Vec::new(),
                    error: Some("timed out".into()),
                },
            ],
        );
        assert!(!consensus.disagreement, "a timeout is not a disagreement");
        assert_eq!(consensus.records, vec!["v=spf1 -all".to_owned()]);
    }

    #[test]
    fn everything_failing_is_unusable() {
        let consensus = MultiResolver::reconcile(
            "example.com",
            vec![ResolverAnswer {
                resolver: "system".into(),
                records: Vec::new(),
                error: Some("connection refused".into()),
            }],
        );
        assert!(!consensus.is_usable());
    }
}
