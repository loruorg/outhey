//! Fetches the records a deliverability verdict is made of.
//!
//! # The layering split
//!
//! This module does **I/O only**. It returns the record strings, the resolver
//! disagreements and the fetch errors; it does not decide whether an SPF record
//! is any good. That judgement is pure, table-testable and belongs in
//! `tp_domain::deliverability`, which owns the parsers for each format.
//!
//! Keeping the split sharp is what makes the checker testable at all: the
//! interesting cases — a DMARC record with `p=none` and no `rua`, an SPF record
//! with eleven lookups, a DKIM key that is 1024 bits — are all decisions about
//! *text*, and none of them need a network.
//!
//! # Names queried
//!
//! | Record | Name |
//! |---|---|
//! | SPF | `<domain>` TXT, entries beginning `v=spf1` |
//! | DKIM | `<selector>._domainkey.<domain>` TXT |
//! | DMARC | `_dmarc.<domain>` TXT |
//! | MTA-STS | `_mta-sts.<domain>` TXT, then `https://mta-sts.<domain>/.well-known/mta-sts.txt` |
//! | TLS-RPT | `_smtp._tls.<domain>` TXT |
//! | MX | `<domain>` MX |

use std::sync::Arc;

use url::Url;

use crate::dns::resolver::{Consensus, MultiResolver};
use crate::egress::{EgressGuard, Purpose};
use crate::error::Result;

/// One record type's fetch outcome.
///
/// A fetch that found nothing and a fetch that failed are different states and
/// must stay different: "this domain has no DMARC record" is a finding, and
/// "we could not ask" is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordFetch {
    /// The DNS name that was queried.
    pub name: String,
    /// Every matching record found, verbatim, with 255-octet character-strings
    /// already rejoined.
    pub values: Vec<String>,
    /// True when the resolvers did not agree.
    pub disagreement: bool,
    /// Per-resolver detail, for the "why does it say that" view.
    pub consensus: Option<Consensus>,
    /// The error, when the lookup could not be performed at all.
    pub error: Option<String>,
}

impl RecordFetch {
    /// An empty result for a name that was never queried.
    #[must_use]
    pub fn not_queried(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            values: Vec::new(),
            disagreement: false,
            consensus: None,
            error: None,
        }
    }

    /// Build from a consensus, keeping only records matching `prefix`.
    ///
    /// The prefix filter matters: a domain's apex TXT records contain Google
    /// site verification, Microsoft tenant proofs and half a dozen other
    /// things, and only the ones starting `v=spf1` are SPF records.
    #[must_use]
    pub fn from_consensus(consensus: Consensus, prefix: Option<&str>) -> Self {
        let values = match prefix {
            None => consensus.records.clone(),
            Some(prefix) => consensus
                .records
                .iter()
                .filter(|record| {
                    record
                        .trim_start()
                        .get(..prefix.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                })
                .cloned()
                .collect(),
        };
        Self {
            name: consensus.name.clone(),
            values,
            disagreement: consensus.disagreement,
            error: (!consensus.is_usable()).then(|| {
                consensus
                    .answers
                    .iter()
                    .filter_map(|a| a.error.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            }),
            consensus: Some(consensus),
        }
    }

    /// The single record, when exactly one was found.
    ///
    /// More than one SPF or DMARC record is itself a fault — RFC 7208 §4.5 and
    /// RFC 7489 §6.6.3 both say the record is then unusable — so this returning
    /// `None` for two records is the correct behaviour, not a lossy shortcut.
    #[must_use]
    pub fn single(&self) -> Option<&str> {
        match self.values.as_slice() {
            [one] => Some(one.as_str()),
            _ => None,
        }
    }

    /// Was anything found?
    #[must_use]
    pub fn is_present(&self) -> bool {
        !self.values.is_empty()
    }
}

/// Everything the checker fetched for one domain.
///
/// Handed wholesale to `tp_domain::deliverability` for scoring. Cloneable
/// because it is cached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRecords {
    /// The domain, lowercased and without a trailing dot.
    pub domain: String,
    /// Apex TXT records beginning `v=spf1`.
    pub spf: RecordFetch,
    /// One entry per selector asked about, in the order asked.
    pub dkim: Vec<(String, RecordFetch)>,
    /// `_dmarc.<domain>` TXT records beginning `v=DMARC1`.
    pub dmarc: RecordFetch,
    /// `_mta-sts.<domain>` TXT records beginning `v=STSv1`.
    pub mta_sts: RecordFetch,
    /// The policy file body, when the TXT record said there is one.
    pub mta_sts_policy: Option<String>,
    /// `_smtp._tls.<domain>` TXT records beginning `v=TLSRPTv1`.
    pub tls_rpt: RecordFetch,
    /// MX exchanges, sorted by preference.
    pub mx: Vec<(u16, String)>,
    /// The error from the MX lookup, if it failed.
    pub mx_error: Option<String>,
}

impl DomainRecords {
    /// Did any lookup see resolvers disagree?
    ///
    /// Surfaced as its own finding. A verdict built on a record only one
    /// resolver can see is not a verdict.
    #[must_use]
    pub fn has_disagreement(&self) -> bool {
        self.spf.disagreement
            || self.dmarc.disagreement
            || self.mta_sts.disagreement
            || self.tls_rpt.disagreement
            || self.dkim.iter().any(|(_, fetch)| fetch.disagreement)
    }

    /// The DKIM record for one selector.
    #[must_use]
    pub fn dkim_for(&self, selector: &str) -> Option<&RecordFetch> {
        self.dkim
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(selector))
            .map(|(_, fetch)| fetch)
    }
}

/// The checker. Cheap to clone.
#[derive(Debug, Clone)]
pub struct DnsChecker {
    resolvers: MultiResolver,
    guard: Arc<EgressGuard>,
    fetch_mta_sts_policy: bool,
}

impl DnsChecker {
    /// Build a checker.
    ///
    /// The egress guard is required even though DNS itself does not go through
    /// it: MTA-STS policy retrieval is an HTTPS fetch to
    /// `mta-sts.<domain>`, which is a user-supplied host like any other.
    #[must_use]
    pub fn new(resolvers: MultiResolver, guard: Arc<EgressGuard>) -> Self {
        Self {
            resolvers,
            guard,
            fetch_mta_sts_policy: true,
        }
    }

    /// Turn off the HTTPS half of the MTA-STS check, leaving the TXT record.
    #[must_use]
    pub fn without_policy_fetch(mut self) -> Self {
        self.fetch_mta_sts_policy = false;
        self
    }

    /// Fetch every record for `domain`, asking about each of `selectors`.
    ///
    /// The lookups run concurrently — six sequential DNS round-trips per domain
    /// would make a 200-domain workspace's scheduled check take minutes.
    pub async fn check(&self, domain: &str, selectors: &[String]) -> Result<DomainRecords> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();

        let dmarc_name = format!("_dmarc.{domain}");
        let sts_name = format!("_mta-sts.{domain}");
        let tls_rpt_name = format!("_smtp._tls.{domain}");

        let spf = self.resolvers.txt_consensus(&domain);
        let dmarc = self.resolvers.txt_consensus(&dmarc_name);
        let sts = self.resolvers.txt_consensus(&sts_name);
        let tls_rpt = self.resolvers.txt_consensus(&tls_rpt_name);
        let dkim = futures::future::join_all(selectors.iter().map(|selector| {
            let name = format!("{selector}._domainkey.{domain}");
            let resolvers = self.resolvers.clone();
            async move { (selector.clone(), resolvers.txt_consensus(&name).await) }
        }));
        let mx = async {
            match self.resolvers.primary() {
                None => (Vec::new(), Some("no resolver configured".to_owned())),
                Some(resolver) => match resolver.mx(&domain).await {
                    Ok(records) => (records, None),
                    Err(err) => (Vec::new(), Some(err.to_string())),
                },
            }
        };

        let (spf, dmarc, sts, tls_rpt, dkim, (mx, mx_error)) =
            futures::join!(spf, dmarc, sts, tls_rpt, dkim, mx);

        let mta_sts = RecordFetch::from_consensus(sts, Some("v=STSv1"));
        let mta_sts_policy = if self.fetch_mta_sts_policy && mta_sts.is_present() {
            self.fetch_policy(&domain).await
        } else {
            None
        };

        Ok(DomainRecords {
            spf: RecordFetch::from_consensus(spf, Some("v=spf1")),
            dkim: dkim
                .into_iter()
                // RFC 6376 allows a public key with no version tag. Multiple
                // separate TXT answers must not be hidden by a prefix filter.
                .map(|(selector, consensus)| {
                    (selector, RecordFetch::from_consensus(consensus, None))
                })
                .collect(),
            dmarc: RecordFetch::from_consensus(dmarc, Some("v=DMARC1")),
            mta_sts,
            mta_sts_policy,
            tls_rpt: RecordFetch::from_consensus(tls_rpt, Some("v=TLSRPTv1")),
            mx,
            mx_error,
            domain,
        })
    }

    /// Retrieve `https://mta-sts.<domain>/.well-known/mta-sts.txt` (RFC 8461 §3.3).
    ///
    /// Returns `None` rather than an error for every failure mode: a missing or
    /// unreachable policy file is a *finding* about the domain, not a fault in
    /// the checker, and it must not abort the other five lookups.
    async fn fetch_policy(&self, domain: &str) -> Option<String> {
        let url: Url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt")
            .parse()
            .ok()?;
        match self.guard.http_get(Purpose::MtaStsPolicy, &url).await {
            Ok(response) if response.status == 200 => Some(response.text().into_owned()),
            Ok(response) => {
                tracing::debug!(
                    domain,
                    status = response.status,
                    "MTA-STS policy not served"
                );
                None
            }
            Err(err) => {
                tracing::debug!(domain, error = %err, "MTA-STS policy fetch failed");
                None
            }
        }
    }

    /// Is this tracking-domain CNAME pointing where we told the customer to
    /// point it?
    ///
    /// DNS only. design-ops-security.md §10.7.5: we never fetch a tracking
    /// domain to verify it, because doing so would let anyone make us issue
    /// requests to a host of their choosing.
    pub async fn verify_cname(&self, name: &str, expected: &str) -> Result<bool> {
        let Some(resolver) = self.resolvers.primary() else {
            return Ok(false);
        };
        let expected = expected.trim_end_matches('.').to_ascii_lowercase();
        let targets = resolver.cname(name).await?;
        Ok(targets
            .iter()
            .any(|target| target.trim_end_matches('.').eq_ignore_ascii_case(&expected)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::resolver::ResolverAnswer;

    fn consensus(name: &str, records: &[&str]) -> Consensus {
        Consensus {
            name: name.into(),
            records: records.iter().map(|r| (*r).to_owned()).collect(),
            disagreement: false,
            answers: vec![ResolverAnswer {
                resolver: "system".into(),
                records: records.iter().map(|r| (*r).to_owned()).collect(),
                error: None,
            }],
        }
    }

    #[test]
    fn apex_txt_noise_is_filtered_out() {
        let fetch = RecordFetch::from_consensus(
            consensus(
                "example.com",
                &[
                    "google-site-verification=abc123",
                    "v=spf1 include:_spf.google.com -all",
                    "MS=ms12345678",
                ],
            ),
            Some("v=spf1"),
        );
        assert_eq!(fetch.values.len(), 1);
        assert_eq!(fetch.single(), Some("v=spf1 include:_spf.google.com -all"));
    }

    #[test]
    fn two_spf_records_have_no_single_value() {
        let fetch = RecordFetch::from_consensus(
            consensus("example.com", &["v=spf1 -all", "v=spf1 include:x -all"]),
            Some("v=spf1"),
        );
        assert!(fetch.is_present());
        assert_eq!(
            fetch.single(),
            None,
            "RFC 7208 §4.5 makes two records unusable; single() must not pick one"
        );
    }

    #[test]
    fn prefix_match_is_case_insensitive() {
        let fetch = RecordFetch::from_consensus(
            consensus("_dmarc.example.com", &["V=DMARC1; p=reject"]),
            Some("v=DMARC1"),
        );
        assert!(fetch.is_present());
    }

    #[test]
    fn a_total_resolver_failure_becomes_an_error_not_an_absence() {
        let failed = Consensus {
            name: "_dmarc.example.com".into(),
            records: Vec::new(),
            disagreement: false,
            answers: vec![ResolverAnswer {
                resolver: "system".into(),
                records: Vec::new(),
                error: Some("timed out".into()),
            }],
        };
        let fetch = RecordFetch::from_consensus(failed, Some("v=DMARC1"));
        assert!(!fetch.is_present());
        assert!(
            fetch.error.is_some(),
            "\"we could not ask\" must not look like \"there is no record\""
        );
    }
}
