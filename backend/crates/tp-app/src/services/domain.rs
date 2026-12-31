//! Sending domains: the generated record set, live verification, the failure
//! catalogue, DKIM key material and the DMARC policy ladder.
//!
//! # The two decisions this module exists to hold
//!
//! **SPF is merged, never replaced.** Two `v=spf1` records at one apex make SPF
//! `permerror` at every receiver, which means SPF fails *entirely* — worse than
//! having none. Every registrar guide in the category says "add a TXT record"
//! without checking whether one is already there. [`spf::merge`] takes the
//! record that is actually published, keeps every mechanism it authorises, adds
//! ours, and returns the diff so it can be shown before anything is written.
//!
//! **A finding names what was observed.** Nothing here returns a boolean. Each
//! entry in [`catalogue`] is one query whose answer an operator can check with
//! `dig`, and each of the four headline failures — a doubled record name, an NS
//! delegation mismatch, two SPF records, a proxied tracking CNAME — is
//! undetectable from any registrar's own guide, which is the whole reason to
//! detect it here.
//!
//! # Layering
//!
//! [`spf`], [`records`] and [`catalogue`] are pure: no clock, no socket, no
//! database. [`DomainService`] is the part that touches both, and it is the
//! only part that needs an [`AppCtx`].

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::domain as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::error::DomainError;
use tp_domain::ids::{DnsCheckId, DomainId, UserId, WorkspaceId};
use tp_mail::dns::checker::{DnsChecker, DomainRecords, RecordFetch};
use tp_mail::dns::resolver::{GuardResolver, MultiResolver};
use tp_mail::egress::{EgressGuard, EgressPolicy, IpCidr};

use crate::AppCtx;
use crate::config::AppConfig;

// ── outbound plumbing ───────────────────────────────────────────────────────
//
// `AppCtx` deliberately carries no DNS resolver and no egress guard (see its
// module docs): WP-01 refused to invent a shape for code that did not exist.
// These two constructors are that shape, built from the configuration that was
// already parsed for them.
//
// INTEGRATION NOTE: when a later package hoists an `Arc<EgressGuard>` onto
// `AppCtx`, delete these and read it from there. Every caller in this package
// goes through these two functions precisely so that change is a one-line edit.

/// Build the SSRF guard from configuration.
///
/// Every socket this package opens goes through it. A host string that reached
/// a `TcpStream::connect` without passing the guard is a server-side request
/// forgery waiting to happen, and this product's core feature is "connect to
/// the mail server the user typed".
pub fn egress_guard(config: &AppConfig) -> Result<Arc<EgressGuard>, DomainError> {
    let resolvers =
        MultiResolver::build(&config.egress.dns_resolvers, config.egress.dns_timeout)
            .map_err(|error| DomainError::whole_request("dns_unavailable", error.to_string()))?;
    let policy = EgressPolicy {
        allow_private: config.egress.allow_private,
        allow_cidrs: parse_cidrs(&config.egress.allow_cidrs),
        deny_cidrs: parse_cidrs(&config.egress.deny_cidrs),
        allow_ports_mail: config.egress.allow_ports_mail.clone(),
        max_redirects: config.egress.max_redirects,
        max_response_bytes: config.egress.max_response_bytes,
        timeout: config.egress.timeout,
        connect_timeout: config
            .egress
            .timeout
            .min(std::time::Duration::from_secs(10)),
        offline_mode: config.egress.offline_mode,
    };
    Ok(Arc::new(EgressGuard::new(
        policy,
        Arc::new(GuardResolver::new(resolvers)),
    )))
}

/// Build the multi-resolver DNS checker.
///
/// Three resolvers by default, so a disagreement renders as
/// `Propagating · 2 of 3 resolvers see it` rather than as a coin flip.
pub fn dns_checker(config: &AppConfig) -> Result<DnsChecker, DomainError> {
    let guard = egress_guard(config)?;
    let resolvers =
        MultiResolver::build(&config.egress.dns_resolvers, config.egress.dns_timeout)
            .map_err(|error| DomainError::whole_request("dns_unavailable", error.to_string()))?;
    Ok(DnsChecker::new(resolvers, guard))
}

/// Convert the configuration's CIDR type into the egress guard's.
///
/// Both are hand-rolled `/`-suffixed networks with the same textual form, and
/// neither crate depends on the other. A CIDR that fails to round-trip is
/// dropped rather than silently widening the policy.
fn parse_cidrs(configured: &[crate::config::TrustedProxy]) -> Vec<IpCidr> {
    configured
        .iter()
        .filter_map(|cidr| cidr.to_string().parse::<IpCidr>().ok())
        .collect()
}

// ── SPF ─────────────────────────────────────────────────────────────────────

/// SPF record parsing, the DNS-term budget, and the merge that never replaces.
pub mod spf {
    /// RFC 7208 §4.6.4: a record needing more than this many DNS-term lookups
    /// is a `permerror` at every receiver.
    pub const DNS_TERM_LIMIT: u8 = 10;

    /// Warn here. One more `include:` after this breaks SPF outright, and the
    /// operator adding it will have no idea why.
    pub const DNS_TERM_WARN_AT: u8 = 8;

    /// The longest a single DNS character-string may be. A value above this
    /// must be published as several quoted strings, and some DNS hosts do that
    /// silently while others do not.
    pub const TXT_STRING_MAX: usize = 255;

    /// One mechanism or modifier.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Term {
        /// The whole term as written, including its qualifier.
        pub raw: String,
        /// Lowercased name: `include`, `ip4`, `a`, `mx`, `ptr`, `exists`,
        /// `redirect`, `exp`, `all`.
        pub name: String,
        /// The part after `:` or `=`, when there is one.
        pub value: Option<String>,
        /// `+`, `-`, `~` or `?`. `+` when omitted.
        pub qualifier: char,
    }

    impl Term {
        /// Does evaluating this term cost a DNS lookup?
        ///
        /// RFC 7208 §4.6.4 counts `include`, `a`, `mx`, `ptr`, `exists` and
        /// `redirect`. `ip4`, `ip6` and `all` cost nothing, which is why
        /// flattening an include into `ip4:` ranges is the standard fix.
        #[must_use]
        pub fn costs_lookup(&self) -> bool {
            matches!(
                self.name.as_str(),
                "include" | "a" | "mx" | "ptr" | "exists" | "redirect"
            )
        }

        /// The comparison key for "do we already authorise this sender".
        ///
        /// Case-insensitive, because DNS names are.
        #[must_use]
        pub fn key(&self) -> String {
            match &self.value {
                Some(value) => format!("{}:{}", self.name, value.to_lowercase()),
                None => self.name.clone(),
            }
        }
    }

    /// A parsed SPF record.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Record {
        /// Every term after `v=spf1`, in order. Order is semantic in SPF.
        pub terms: Vec<Term>,
        /// The qualifier on the final `all`, when there is one.
        pub all_qualifier: Option<char>,
    }

    impl Record {
        /// How many DNS-term lookups evaluating this record costs.
        #[must_use]
        pub fn dns_terms(&self) -> u8 {
            let count = self.terms.iter().filter(|t| t.costs_lookup()).count();
            u8::try_from(count).unwrap_or(u8::MAX)
        }

        /// Is this record over the RFC 7208 budget?
        #[must_use]
        pub fn over_limit(&self) -> bool {
            self.dns_terms() > DNS_TERM_LIMIT
        }

        /// Does it authorise every host on the internet?
        #[must_use]
        pub fn is_plus_all(&self) -> bool {
            self.all_qualifier == Some('+')
        }

        /// Does it use the deprecated `ptr` mechanism?
        #[must_use]
        pub fn uses_ptr(&self) -> bool {
            self.terms.iter().any(|term| term.name == "ptr")
        }
    }

    /// Why a record could not be parsed. Receivers treat any of these as
    /// `permerror`, which is indistinguishable from having no SPF at all.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum ParseError {
        /// The value does not begin `v=spf1`.
        #[error("an SPF record must begin with `v=spf1`")]
        NotSpf,
        /// A term had no name.
        #[error("`{0}` is not a valid SPF term")]
        BadTerm(String),
    }

    /// Parse one SPF record.
    ///
    /// Whitespace-separated, case-insensitive in the mechanism names and
    /// case-preserving in the values, exactly as RFC 7208 §4.6.1 describes.
    pub fn parse(value: &str) -> Result<Record, ParseError> {
        let mut parts = value.split_whitespace();
        let version = parts.next().ok_or(ParseError::NotSpf)?;
        if !version.eq_ignore_ascii_case("v=spf1") {
            return Err(ParseError::NotSpf);
        }
        let mut terms = Vec::new();
        let mut all_qualifier = None;
        for raw in parts {
            let (qualifier, body) = match raw.chars().next() {
                Some(q @ ('+' | '-' | '~' | '?')) => (q, raw.get(1..).unwrap_or_default()),
                _ => ('+', raw),
            };
            if body.is_empty() {
                return Err(ParseError::BadTerm(raw.to_owned()));
            }
            let (name, value) = match body.split_once([':', '=']) {
                Some((name, value)) => (name.to_lowercase(), Some(value.to_owned())),
                None => (body.to_lowercase(), None),
            };
            if name == "all" {
                all_qualifier = Some(qualifier);
            }
            terms.push(Term {
                raw: raw.to_owned(),
                name,
                value,
                qualifier,
            });
        }
        Ok(Record {
            terms,
            all_qualifier,
        })
    }

    /// The result of merging our mechanisms into whatever is published.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Merge {
        /// The single record to publish. **Never a second record.**
        pub value: String,
        /// Mechanisms we added.
        pub added: Vec<String>,
        /// Mechanisms that were already there and are being preserved. This is
        /// the operator's *other* mail, and losing it is the failure mode the
        /// whole function exists to prevent.
        pub kept: Vec<String>,
        /// True when there was already an SPF record. Rendered as the
        /// `spf.merge_would_replace` warning if anything ever writes without
        /// merging.
        pub had_existing: bool,
        /// DNS-term cost of the merged record.
        pub dns_terms: u8,
        /// True when the merge would exceed RFC 7208's budget, which would make
        /// SPF fail outright. The caller must refuse rather than publish it.
        pub over_limit: bool,
        /// True when the merged value needs splitting into quoted strings.
        pub needs_split: bool,
    }

    impl Merge {
        /// The value pre-split into 255-octet strings, which is the form some
        /// DNS hosts require and most operators do not know about.
        #[must_use]
        pub fn split_value(&self) -> Vec<String> {
            split(&self.value)
        }
    }

    /// Merge `required` mechanisms into whatever is currently published.
    ///
    /// - An existing record's terms are kept, **in their original order**,
    ///   because order is semantic in SPF.
    /// - A required mechanism already present is not duplicated.
    /// - The existing `all` qualifier wins unless the caller states one: an
    ///   operator who chose `-all` did so deliberately.
    /// - The result is always exactly one record.
    ///
    /// `existing` is what the resolvers actually returned. Passing `None` means
    /// there is genuinely no SPF record — not that we did not look.
    #[must_use]
    pub fn merge(existing: Option<&Record>, required: &[String], qualifier: Option<char>) -> Merge {
        let mut terms: Vec<Term> = Vec::new();
        let mut kept = Vec::new();
        let mut existing_all = None;

        if let Some(record) = existing {
            existing_all = record.all_qualifier;
            for term in &record.terms {
                if term.name == "all" {
                    continue;
                }
                kept.push(term.raw.clone());
                terms.push(term.clone());
            }
        }

        let mut added = Vec::new();
        for mechanism in required {
            let Ok(parsed) = parse(&format!("v=spf1 {mechanism}")) else {
                continue;
            };
            let Some(term) = parsed.terms.into_iter().next() else {
                continue;
            };
            if terms.iter().any(|held| held.key() == term.key()) {
                continue;
            }
            added.push(term.raw.clone());
            terms.push(term);
        }

        let all = qualifier.or(existing_all).unwrap_or('~');
        let mut value = String::from("v=spf1");
        for term in &terms {
            value.push(' ');
            value.push_str(&term.raw);
        }
        value.push(' ');
        value.push(all);
        value.push_str("all");

        let dns_terms =
            u8::try_from(terms.iter().filter(|t| t.costs_lookup()).count()).unwrap_or(u8::MAX);

        Merge {
            needs_split: value.len() > TXT_STRING_MAX,
            over_limit: dns_terms > DNS_TERM_LIMIT,
            dns_terms,
            value,
            added,
            kept,
            had_existing: existing.is_some(),
        }
    }

    /// Split a TXT value into 255-octet character-strings.
    ///
    /// A `p=` or a long SPF value that fails to parse at the receiver is almost
    /// always a DNS host that stored the value truncated rather than split.
    #[must_use]
    pub fn split(value: &str) -> Vec<String> {
        if value.len() <= TXT_STRING_MAX {
            return vec![value.to_owned()];
        }
        let mut chunks = Vec::new();
        let mut rest = value;
        while !rest.is_empty() {
            let mut end = TXT_STRING_MAX.min(rest.len());
            while end > 0 && !rest.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            if end == 0 {
                break;
            }
            let (head, tail) = rest.split_at(end);
            chunks.push(head.to_owned());
            rest = tail;
        }
        chunks
    }
}

// ── the generated record set ────────────────────────────────────────────────

/// Per-provider record-set generation.
pub mod records {
    use super::spf;

    /// Which generator produced a record set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Preset {
        /// Google Workspace / Gmail.
        GoogleWorkspace,
        /// Microsoft 365 / Exchange Online.
        Microsoft365,
        /// The operator runs their own MTA and we sign.
        OwnMta,
        /// A third-party relay sends and we sign.
        Relay,
        /// Something else. **We never invent an MX we cannot know.**
        Other,
    }

    impl Preset {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::GoogleWorkspace => "google_workspace",
                Self::Microsoft365 => "microsoft_365",
                Self::OwnMta => "own_mta",
                Self::Relay => "relay",
                Self::Other => "other",
            }
        }

        /// Parse the database spelling.
        #[must_use]
        pub fn parse(value: &str) -> Option<Self> {
            match value {
                "google_workspace" => Some(Self::GoogleWorkspace),
                "microsoft_365" => Some(Self::Microsoft365),
                "own_mta" => Some(Self::OwnMta),
                "relay" => Some(Self::Relay),
                "other" => Some(Self::Other),
                _ => None,
            }
        }

        /// The SPF mechanisms this provider requires.
        #[must_use]
        pub fn spf_mechanisms(self) -> Vec<String> {
            match self {
                Self::GoogleWorkspace => vec!["include:_spf.google.com".to_owned()],
                Self::Microsoft365 => vec!["include:spf.protection.outlook.com".to_owned()],
                // Nothing is knowable here without operator input: an invented
                // `include:` would authorise a sender the operator does not use.
                Self::OwnMta | Self::Relay | Self::Other => Vec::new(),
            }
        }

        /// The MX hosts this provider publishes, with preferences.
        ///
        /// Google's five are a documented, stable, publicly-required set.
        /// Microsoft's is derived from the tenant's own token and is therefore
        /// **not** knowable without it — [`generate`] omits MX entirely rather
        /// than guessing, and the record table asks for the token instead.
        #[must_use]
        pub fn mx_hosts(self) -> Vec<(i32, &'static str)> {
            match self {
                Self::GoogleWorkspace => vec![
                    (1, "aspmx.l.google.com"),
                    (5, "alt1.aspmx.l.google.com"),
                    (5, "alt2.aspmx.l.google.com"),
                    (10, "alt3.aspmx.l.google.com"),
                    (10, "alt4.aspmx.l.google.com"),
                ],
                Self::Microsoft365 | Self::OwnMta | Self::Relay | Self::Other => Vec::new(),
            }
        }
    }

    /// One record the operator must publish.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[allow(
        clippy::struct_field_names,
        reason = "`generated_from` records the generator inputs that explain the value; it is a different thing from the record itself, not a repetition of the type name"
    )]
    pub struct Generated {
        /// The `dns_record_kind` key.
        pub record_kind: &'static str,
        /// The DNS type.
        pub dns_type: &'static str,
        /// FQDN, never the registrar's `@` shorthand — half the failures in
        /// the catalogue come from operators typing `@` or a full name into a
        /// field that already appends the domain.
        pub host: String,
        /// The value.
        pub value: String,
        /// Pre-split, for the values that need it.
        pub split_value: Vec<String>,
        /// Advisory TTL.
        pub ttl_seconds: Option<i32>,
        /// MX preference.
        pub mx_priority: Option<i32>,
        /// `replace` | `merge` | `append_only`. SPF is always `merge`.
        pub merge_policy: &'static str,
        /// Whether absence is a failure or a suggestion.
        pub required: bool,
        /// Render order.
        pub display_order: i32,
        /// The inputs the generator used, so the value is explainable.
        pub generated_from: serde_json::Value,
    }

    /// What [`generate`] needs.
    #[derive(Debug, Clone)]
    pub struct Inputs {
        /// The domain, lowercased.
        pub domain: String,
        /// Which generator.
        pub preset: Preset,
        /// The SPF record currently published, if any. Merged, never replaced.
        pub existing_spf: Option<spf::Record>,
        /// The final SPF mechanism the operator chose.
        pub spf_qualifier: Option<char>,
        /// Our DKIM selector and its TXT value, when we hold the key.
        pub dkim: Option<(String, String)>,
        /// The Microsoft tenant token, e.g. `acme-com`. Without it the two
        /// Microsoft DKIM CNAMEs and the MX are not knowable.
        pub tenant_token: Option<String>,
        /// Where DMARC aggregate reports should go.
        pub dmarc_rua: Option<String>,
        /// The current DMARC policy rung.
        pub dmarc_policy: String,
        /// The tracking host and its CNAME target, when the workspace has one.
        pub tracking: Option<(String, String)>,
        /// Where TLS-RPT reports should go.
        pub tls_rpt_rua: Option<String>,
    }

    /// Generate the record set for one domain.
    ///
    /// The rule that shows up three times below: **we never invent a value we
    /// cannot know.** No MX for Microsoft without the tenant token, no DKIM for
    /// a provider-managed key we have not been told the selector for, no
    /// `include:` for a relay the operator has not named. A generated record
    /// that is wrong is worse than an absent one, because the operator will
    /// publish it.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "one record generator per provider preset, written as a flat sequence so the full published record set can be read top to bottom"
    )]
    pub fn generate(inputs: &Inputs) -> Vec<Generated> {
        let domain = inputs.domain.as_str();
        let mut out = Vec::new();

        for (priority, host) in inputs.preset.mx_hosts() {
            out.push(Generated {
                record_kind: "mx",
                dns_type: "MX",
                host: domain.to_owned(),
                value: host.to_owned(),
                split_value: Vec::new(),
                ttl_seconds: Some(3600),
                mx_priority: Some(priority),
                merge_policy: "replace",
                required: true,
                display_order: 10,
                generated_from: serde_json::json!({ "preset": inputs.preset.as_str() }),
            });
        }
        if inputs.preset == Preset::Microsoft365
            && let Some(token) = inputs.tenant_token.as_deref()
        {
            out.push(Generated {
                record_kind: "mx",
                dns_type: "MX",
                host: domain.to_owned(),
                value: format!("{token}.mail.protection.outlook.com"),
                split_value: Vec::new(),
                ttl_seconds: Some(3600),
                mx_priority: Some(0),
                merge_policy: "replace",
                required: true,
                display_order: 10,
                generated_from: serde_json::json!({
                    "preset": inputs.preset.as_str(),
                    "tenant_token": token,
                }),
            });
        }

        // SPF: merged, never replaced.
        let merge = spf::merge(
            inputs.existing_spf.as_ref(),
            &inputs.preset.spf_mechanisms(),
            inputs.spf_qualifier,
        );
        out.push(Generated {
            record_kind: "spf",
            dns_type: "TXT",
            host: domain.to_owned(),
            split_value: merge.split_value(),
            value: merge.value.clone(),
            ttl_seconds: Some(3600),
            mx_priority: None,
            merge_policy: "merge",
            required: true,
            display_order: 20,
            generated_from: serde_json::json!({
                "preset": inputs.preset.as_str(),
                "kept": merge.kept,
                "added": merge.added,
                "dns_terms": merge.dns_terms,
                "over_limit": merge.over_limit,
            }),
        });

        if let Some((selector, txt)) = inputs.dkim.as_ref() {
            out.push(Generated {
                record_kind: "dkim",
                dns_type: "TXT",
                host: format!("{selector}._domainkey.{domain}"),
                split_value: spf::split(txt),
                value: txt.clone(),
                ttl_seconds: Some(3600),
                mx_priority: None,
                merge_policy: "replace",
                required: true,
                display_order: 30,
                generated_from: serde_json::json!({ "selector": selector }),
            });
        }

        // Microsoft publishes two CNAMEs derived from the tenant token. Both,
        // or neither: one alone signs nothing and looks correct.
        if inputs.preset == Preset::Microsoft365
            && let Some(token) = inputs.tenant_token.as_deref()
        {
            for index in 1_u8..=2 {
                out.push(Generated {
                    record_kind: "dkim_cname",
                    dns_type: "CNAME",
                    host: format!("selector{index}._domainkey.{domain}"),
                    value: format!("selector{index}-{token}._domainkey.{token}.onmicrosoft.com"),
                    split_value: Vec::new(),
                    ttl_seconds: Some(3600),
                    mx_priority: None,
                    merge_policy: "replace",
                    required: true,
                    display_order: 31,
                    generated_from: serde_json::json!({
                        "tenant_token": token,
                        "selector_index": index,
                    }),
                });
            }
        }

        let mut dmarc = format!("v=DMARC1; p={}", inputs.dmarc_policy);
        if let Some(rua) = inputs.dmarc_rua.as_deref() {
            dmarc.push_str("; rua=mailto:");
            dmarc.push_str(rua);
        }
        // RFC 9989 removed `pct=`; generating it would produce a rollout that
        // is not partial in the way it appears. The ladder handles staging.
        out.push(Generated {
            record_kind: "dmarc",
            dns_type: "TXT",
            host: format!("_dmarc.{domain}"),
            split_value: Vec::new(),
            value: dmarc,
            ttl_seconds: Some(3600),
            mx_priority: None,
            merge_policy: "replace",
            required: true,
            display_order: 40,
            generated_from: serde_json::json!({ "policy": inputs.dmarc_policy }),
        });

        if let Some((host, target)) = inputs.tracking.as_ref() {
            out.push(Generated {
                record_kind: "tracking_cname",
                dns_type: "CNAME",
                host: host.clone(),
                value: target.clone(),
                split_value: Vec::new(),
                // Short, because a tracking host moves when the instance moves.
                ttl_seconds: Some(300),
                mx_priority: None,
                merge_policy: "replace",
                required: false,
                display_order: 50,
                generated_from: serde_json::json!({ "target": target }),
            });
        }

        if let Some(rua) = inputs.tls_rpt_rua.as_deref() {
            out.push(Generated {
                record_kind: "tls_rpt",
                dns_type: "TXT",
                host: format!("_smtp._tls.{domain}"),
                value: format!("v=TLSRPTv1; rua=mailto:{rua}"),
                split_value: Vec::new(),
                ttl_seconds: Some(3600),
                mx_priority: None,
                merge_policy: "replace",
                required: false,
                display_order: 70,
                generated_from: serde_json::json!({ "rua": rua }),
            });
        }

        out
    }
}

// ── the failure catalogue ───────────────────────────────────────────────────

/// The named failures, each detectable with one query and invisible to every
/// registrar's own setup guide.
pub mod catalogue {
    /// One finding, ready to be written to `dns_check_finding`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Finding {
        /// The catalogue code, e.g. `ns.doubled_name`.
        pub code: &'static str,
        /// One line naming what was observed. Never a template with a blank in
        /// it — the observed value is interpolated here.
        pub detail: String,
        /// Structured evidence, so the UI can render a diff rather than prose.
        pub data: serde_json::Value,
        /// Whether the evidence is a heuristic, so the finding asks a question
        /// rather than asserting a verdict.
        pub advisory: bool,
    }

    /// The name a doubled record ends up at.
    ///
    /// An operator who types `selector1._domainkey.acme.com` into a Host field
    /// that already appends the zone gets
    /// `selector1._domainkey.acme.com.acme.com`. Every registrar's own guide
    /// says "enter the host"; none of them says which form. We query the
    /// doubled name explicitly, which is one extra lookup and the difference
    /// between "record absent" and an actionable answer.
    #[must_use]
    pub fn doubled_name(host: &str, domain: &str) -> String {
        format!("{host}.{domain}")
    }

    /// The record was entered with the domain appended twice.
    ///
    /// `found_at_doubled` is the answer set from querying [`doubled_name`].
    #[must_use]
    pub fn detect_doubled_name(
        host: &str,
        domain: &str,
        found_at_expected: bool,
        found_at_doubled: &[String],
    ) -> Option<Finding> {
        if found_at_expected || found_at_doubled.is_empty() {
            return None;
        }
        let doubled = doubled_name(host, domain);
        Some(Finding {
            code: "ns.doubled_name",
            detail: format!(
                "Nothing at {host}, but a record exists at {doubled}. The host was \
                 entered fully-qualified into a field that appends the domain."
            ),
            data: serde_json::json!({
                "expected_name": host,
                "found_at": doubled,
                "observed": found_at_doubled,
            }),
            advisory: false,
        })
    }

    /// The parent zone delegates somewhere other than the DNS host being edited.
    ///
    /// Records written at the configured host are then not the ones the
    /// internet reads — the operator edits, we verify, and both are correct
    /// about different zones. Detected by comparing the parent's NS set against
    /// the nameservers the configured DNS host actually serves.
    #[must_use]
    pub fn detect_ns_delegation_mismatch(
        domain: &str,
        parent_ns: &[String],
        configured_ns: &[String],
    ) -> Option<Finding> {
        if parent_ns.is_empty() || configured_ns.is_empty() {
            return None;
        }
        let normalise = |name: &String| name.trim_end_matches('.').to_lowercase();
        let parent: Vec<String> = parent_ns.iter().map(normalise).collect();
        let configured: Vec<String> = configured_ns.iter().map(normalise).collect();
        if parent.iter().any(|ns| configured.contains(ns)) {
            return None;
        }
        Some(Finding {
            code: "ns.delegation_mismatch",
            detail: format!(
                "{domain} is delegated to {}, not to the DNS host you are editing ({}). \
                 Records written there are not the ones the internet reads.",
                parent.join(", "),
                configured.join(", ")
            ),
            data: serde_json::json!({ "parent_ns": parent, "configured_ns": configured }),
            advisory: false,
        })
    }

    /// More than one `v=spf1` record at one name.
    ///
    /// RFC 7208 makes SPF `permerror` in that case, so SPF fails **entirely**.
    /// This is the reason [`super::spf::merge`] exists, and it is one `count`
    /// away from being detectable — which is why every guide that says "add a
    /// TXT record" is dangerous.
    #[must_use]
    pub fn detect_two_spf_records(name: &str, txt_values: &[String]) -> Option<Finding> {
        let spf: Vec<&String> = txt_values
            .iter()
            .filter(|value| {
                value
                    .trim_start()
                    .get(..6)
                    .is_some_and(|head| head.eq_ignore_ascii_case("v=spf1"))
            })
            .collect();
        if spf.len() < 2 {
            return None;
        }
        Some(Finding {
            code: "spf.multiple_records",
            detail: format!(
                "{} v=spf1 records exist at {name}. RFC 7208 makes SPF permerror with more \
                 than one, so SPF is failing entirely right now — merge them into one value.",
                spf.len()
            ),
            data: serde_json::json!({ "name": name, "records": spf }),
            advisory: false,
        })
    }

    /// The tracking CNAME resolves through a CDN or reverse proxy.
    ///
    /// Which breaks HTTP-01 issuance and can rewrite links. Two confidence
    /// levels, deliberately:
    ///
    /// - the answer is a CNAME to a **known proxy hostname** → definite;
    /// - the answer is only an **address-range match** against the bundled,
    ///   versioned CDN list → advisory, with the observed address shown.
    ///
    /// A stale range list then produces a question rather than a false failure.
    /// The list ships with releases and never triggers an outbound fetch.
    #[must_use]
    pub fn detect_proxied_tracking_cname(
        host: &str,
        cname_answers: &[String],
        addresses: &[std::net::IpAddr],
        proxy_hostname_suffixes: &[&str],
        proxy_ranges: &[(std::net::IpAddr, u8, &str)],
    ) -> Option<Finding> {
        for answer in cname_answers {
            let target = answer.trim_end_matches('.').to_lowercase();
            if let Some(suffix) = proxy_hostname_suffixes
                .iter()
                .find(|suffix| target.ends_with(*suffix))
            {
                return Some(Finding {
                    code: "tracking.cname_proxied",
                    detail: format!(
                        "{host} resolves through {target}, which is a proxy. Set the record \
                         to DNS-only: a proxied tracking host breaks certificate issuance \
                         and can rewrite your links."
                    ),
                    data: serde_json::json!({
                        "host": host, "cname": target, "matched": suffix,
                        "confidence": "hostname",
                    }),
                    advisory: false,
                });
            }
        }
        for address in addresses {
            if let Some((network, prefix, label)) = proxy_ranges
                .iter()
                .find(|(network, prefix, _)| contains(*network, *prefix, *address))
            {
                return Some(Finding {
                    code: "tracking.cname_proxied",
                    detail: format!(
                        "{host} resolves to {address}, which is inside a range published by \
                         {label}. If that is a proxy, set the record to DNS-only."
                    ),
                    data: serde_json::json!({
                        "host": host,
                        "address": address.to_string(),
                        "range": format!("{network}/{prefix}"),
                        "operator": label,
                        "confidence": "address_range",
                    }),
                    // The list is bundled and versioned, so it can be stale.
                    // A stale list must produce a question, not a failure.
                    advisory: true,
                });
            }
        }
        None
    }

    /// The DNS host stored the surrounding quotes as part of the value.
    #[must_use]
    pub fn detect_literal_quotes(name: &str, observed: &str) -> Option<Finding> {
        if !(observed.starts_with('"') || observed.ends_with('"')) {
            return None;
        }
        Some(Finding {
            code: "ns.literal_quotes_stored",
            detail: format!(
                "The value at {name} begins or ends with a literal quote character. Your DNS \
                 host stored the quotes as part of the value; re-enter it without them."
            ),
            data: serde_json::json!({ "name": name, "observed": observed }),
            advisory: false,
        })
    }

    /// The record exists but does not match what we generated.
    ///
    /// The evidence is a character-level position, because the difference is
    /// very often an invisible character an operator cannot see in a text
    /// field.
    #[must_use]
    pub fn detect_value_differs(name: &str, expected: &str, observed: &str) -> Option<Finding> {
        if expected == observed {
            return None;
        }
        let position = expected
            .char_indices()
            .zip(observed.char_indices())
            .find(|((_, a), (_, b))| a != b)
            .map_or(expected.len().min(observed.len()), |((index, _), _)| index);
        Some(Finding {
            code: "ns.value_differs",
            detail: format!(
                "The record at {name} does not match the generated value; they first differ \
                 at character {position}."
            ),
            data: serde_json::json!({
                "name": name,
                "expected": expected,
                "observed": observed,
                "first_difference_at": position,
                "expected_has_trailing_space": expected.ends_with(' '),
                "observed_has_trailing_space": observed.ends_with(' '),
            }),
            advisory: false,
        })
    }

    /// Is `address` inside `network/prefix`?
    ///
    /// Bitwise, on the address's own octets, so an IPv4-in-IPv6 mismatch simply
    /// does not match rather than being coerced into one.
    fn contains(network: std::net::IpAddr, prefix: u8, address: std::net::IpAddr) -> bool {
        use std::net::IpAddr;
        match (network, address) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => masked_eq(&net.octets(), &addr.octets(), prefix),
            (IpAddr::V6(net), IpAddr::V6(addr)) => masked_eq(&net.octets(), &addr.octets(), prefix),
            _ => false,
        }
    }

    /// Compare two address byte strings under a prefix mask.
    fn masked_eq(network: &[u8], address: &[u8], prefix: u8) -> bool {
        let full_bytes = usize::from(prefix).checked_div(8).unwrap_or(0);
        let remainder = u32::from(prefix).checked_rem(8).unwrap_or(0);
        let Some(network_head) = network.get(..full_bytes.min(network.len())) else {
            return false;
        };
        let Some(address_head) = address.get(..full_bytes.min(address.len())) else {
            return false;
        };
        if network_head != address_head {
            return false;
        }
        if remainder == 0 {
            return true;
        }
        let mask = 0xFF_u8 << (8_u32.saturating_sub(remainder));
        match (network.get(full_bytes), address.get(full_bytes)) {
            (Some(a), Some(b)) => (a & mask) == (b & mask),
            _ => false,
        }
    }

    /// The bundled proxy hostname suffixes.
    ///
    /// Shipped in the repository and updated with releases, like the
    /// enhanced-status-code table. Never fetched at runtime.
    pub const PROXY_HOSTNAME_SUFFIXES: &[&str] = &[
        "cdn.cloudflare.net",
        "cloudflare.net",
        "cloudfront.net",
        "akamaiedge.net",
        "akamai.net",
        "fastly.net",
        "azureedge.net",
        "edgekey.net",
    ];
}

// ── the re-check cadence ladder ─────────────────────────────────────────────

/// How long a domain stays on each rung after an edit.
///
/// These are **unmeasured defaults**, chosen so a record published in the
/// registrar's UI flips in the operator's browser while they are still looking
/// at it, and so two hundred domains do not enter the fast rung together and
/// get rate-limited by public resolvers. They are constants rather than
/// claims, and an instance may tune them.
pub mod cadence {
    use chrono::Duration;
    use tp_db::repo::domain::CheckCadence;

    /// How long the fast rung lasts after an edit.
    pub const FAST_WINDOW_MINUTES: i64 = 10;
    /// How often the fast rung re-checks.
    pub const FAST_INTERVAL_SECONDS: i64 = 30;
    /// How long the medium rung lasts.
    pub const MEDIUM_WINDOW_MINUTES: i64 = 60;
    /// How often the medium rung re-checks.
    pub const MEDIUM_INTERVAL_SECONDS: i64 = 120;
    /// How often the slow rung re-checks, forever.
    pub const SLOW_INTERVAL_SECONDS: i64 = 900;

    /// The interval a rung re-checks at.
    #[must_use]
    pub const fn interval(cadence: CheckCadence) -> Option<Duration> {
        match cadence {
            CheckCadence::Fast => Some(Duration::seconds(FAST_INTERVAL_SECONDS)),
            CheckCadence::Medium => Some(Duration::seconds(MEDIUM_INTERVAL_SECONDS)),
            CheckCadence::Slow => Some(Duration::seconds(SLOW_INTERVAL_SECONDS)),
            CheckCadence::Paused => None,
        }
    }

    /// The rung a domain should be on, `minutes_since_edit` after its last edit.
    #[must_use]
    pub const fn rung_for(minutes_since_edit: i64) -> CheckCadence {
        if minutes_since_edit < FAST_WINDOW_MINUTES {
            CheckCadence::Fast
        } else if minutes_since_edit < MEDIUM_WINDOW_MINUTES {
            CheckCadence::Medium
        } else {
            CheckCadence::Slow
        }
    }
}

// ── the service ─────────────────────────────────────────────────────────────

/// Domains, their record sets, and their verification.
#[derive(Debug, Clone)]
pub struct DomainService {
    ctx: AppCtx,
}

/// What one verification sweep produced, as the API renders it.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// The run.
    pub run_id: repo::DnsCheckRunId,
    /// The domain-level verdict.
    pub overall: repo::DomainStatus,
    /// Severity tallies.
    pub tally: repo::SeverityTally,
    /// Every finding, worst first.
    pub findings: Vec<catalogue::Finding>,
    /// Which resolvers answered.
    pub resolvers_used: Vec<String>,
}

/// The generator inputs for a domain nobody has told us anything about yet.
///
/// Everything the operator has not supplied is `None`, and that is the whole
/// discipline of [`records::generate`]: no MX for Microsoft without the tenant
/// token, no DKIM line before a key exists, no `rua=` address invented on the
/// operator's behalf. What is knowable from the row alone — the name, the
/// preset, the stored SPF qualifier and the current DMARC rung — is used, and
/// nothing else is guessed. Re-running [`DomainService::regenerate_records`]
/// with richer inputs adds the rest and retires nothing that is still correct.
fn initial_inputs(row: &repo::DomainRow, preset: records::Preset) -> records::Inputs {
    records::Inputs {
        domain: row.domain.clone(),
        preset,
        existing_spf: None,
        // Stored as the full `all` mechanism (`~all`); the generator wants
        // just its qualifier, and anything that is not one is no answer
        // rather than a wrong one.
        spf_qualifier: row
            .spf_qualifier
            .chars()
            .next()
            .filter(|char| matches!(char, '~' | '-' | '?' | '+')),
        dkim: None,
        tenant_token: None,
        dmarc_rua: None,
        dmarc_policy: row.dmarc_ladder_stage.clone(),
        tracking: None,
        tls_rpt_rua: None,
    }
}

impl DomainService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Add a sending domain and generate its record set.
    ///
    /// The domain lands on the fast cadence rung immediately, so the operator
    /// pasting records into a registrar sees the rows flip while they watch —
    /// there is no verify-button ritual.
    pub async fn create(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        domain_name: &str,
        preset: records::Preset,
        created_by: Option<UserId>,
    ) -> Result<repo::DomainRow, DomainError> {
        let normalised = normalise_domain(domain_name)?;
        let registrable = registrable_domain(&normalised);
        let now = self.ctx.now();

        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;

        let row = repo::insert(
            &mut tx,
            &repo::NewDomain {
                id: DomainId::new(),
                workspace_id: workspace,
                domain: normalised.clone(),
                registrable_domain: registrable,
                purpose: "sending".to_owned(),
                provider_preset: preset.as_str().to_owned(),
                provider_tenant_id: None,
                dns_host: None,
                created_by,
            },
        )
        .await
        .map_err(map_db("domain"))?;

        // The record set, in the same transaction as the row it belongs to.
        // A domain with no expectations is a setup screen with nothing to
        // paste and a verification sweep with nothing to check, so the two
        // are written together or not at all.
        Self::write_records(
            &mut tx,
            workspace,
            row.id,
            &records::generate(&initial_inputs(&row, preset)),
            now,
        )
        .await?;

        repo::set_cadence(
            &mut tx,
            workspace,
            row.id,
            repo::CheckCadence::Fast,
            Some(now + Duration::minutes(cadence::FAST_WINDOW_MINUTES)),
            now,
        )
        .await
        .map_err(map_db("domain"))?;

        commit(tx).await.map_err(map_db("domain"))?;
        Ok(row)
    }

    /// Write one generated record set into an already-open transaction.
    ///
    /// The single writer of `domain_record_expectation`. [`Self::create`] and
    /// [`Self::regenerate_records`] share it rather than each holding a copy:
    /// a first record set that disagreed with a regenerated one would show the
    /// operator different DNS on the second visit than on the first, and the
    /// retire-what-is-no-longer-generated half is exactly the part a second
    /// copy would forget.
    async fn write_records(
        tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
        workspace: WorkspaceId,
        domain: DomainId,
        generated: &[records::Generated],
        now: DateTime<Utc>,
    ) -> Result<Vec<repo::RecordExpectationRow>, DomainError> {
        let mut written = Vec::with_capacity(generated.len());
        let mut keep = Vec::with_capacity(generated.len());
        for record in generated {
            let row = repo::upsert_expectation(
                &mut *tx,
                &repo::NewRecordExpectation {
                    id: repo::RecordExpectationId::new(),
                    workspace_id: workspace,
                    domain_id: domain,
                    record_kind: record.record_kind.to_owned(),
                    dns_type: record.dns_type.to_owned(),
                    host: record.host.clone(),
                    value: record.value.clone(),
                    split_value: record.split_value.clone(),
                    ttl_seconds: record.ttl_seconds,
                    mx_priority: record.mx_priority,
                    source: "generated".to_owned(),
                    merge_policy: record.merge_policy.to_owned(),
                    required: record.required,
                    dkim_key_id: None,
                    generated_from: record.generated_from.clone(),
                    display_order: record.display_order,
                },
            )
            .await
            .map_err(map_db("domain"))?;
            keep.push(row.id);
            written.push(row);
        }

        repo::retire_expectations_except(&mut *tx, workspace, domain, &keep, now)
            .await
            .map_err(map_db("domain"))?;

        Ok(written)
    }

    /// Regenerate a domain's record set from the current inputs.
    ///
    /// Idempotent: the unique index on `(domain, kind, host, value)` turns an
    /// unchanged regeneration into an update, and anything the generator no
    /// longer produces is retired rather than deleted so old checks still
    /// resolve.
    pub async fn regenerate_records(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        domain: DomainId,
        inputs: &records::Inputs,
    ) -> Result<Vec<repo::RecordExpectationRow>, DomainError> {
        let now = self.ctx.now();
        let generated = records::generate(inputs);

        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;

        let written = Self::write_records(&mut tx, workspace, domain, &generated, now).await?;

        // An edit puts the domain back on the fast rung: the operator is
        // watching right now.
        repo::set_cadence(
            &mut tx,
            workspace,
            domain,
            repo::CheckCadence::Fast,
            Some(now + Duration::minutes(cadence::FAST_WINDOW_MINUTES)),
            now,
        )
        .await
        .map_err(map_db("domain"))?;

        commit(tx).await.map_err(map_db("domain"))?;
        Ok(written)
    }

    /// Run one verification sweep and persist everything it observed.
    ///
    /// The checker is passed in rather than held, because a DNS resolver is a
    /// process-level resource and this service is constructed per request.
    #[allow(
        clippy::too_many_lines,
        reason = "one verification pass: resolve every expectation, record per-resolver observations, then evaluate findings. The stages share too much local state to split cheaply"
    )]
    pub async fn verify(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        domain: DomainId,
        checker: &DnsChecker,
        trigger: &str,
        deep: bool,
    ) -> Result<VerificationResult, DomainError> {
        let now = self.ctx.now();

        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        let row = repo::find(&mut conn, workspace, domain)
            .await
            .map_err(map_db("domain"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such domain"))?;
        let expectations = repo::expectations(&mut conn, workspace, domain)
            .await
            .map_err(map_db("domain"))?;
        let keys = repo::dkim_keys(&mut conn, workspace, domain)
            .await
            .map_err(map_db("domain"))?;
        let catalogue_rows = repo::finding_catalogue(&mut conn, workspace)
            .await
            .map_err(map_db("domain"))?;
        drop(conn);

        let selectors: Vec<String> = keys
            .iter()
            .filter(|key| key.rotation_state != "revoked" && key.rotation_state != "retired")
            .map(|key| key.selector.clone())
            .collect();

        // The network call happens with **no** database connection held. A
        // transaction spanning a DNS sweep would hold row locks for as long as
        // three public resolvers take to answer.
        let observed = checker
            .check(&row.domain, &selectors)
            .await
            .map_err(|error| DomainError::whole_request("dns_failed", error.to_string()))?;

        let evaluation = evaluate(&row, &expectations, &observed, &catalogue_rows);

        let run_id = repo::DnsCheckRunId::new();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        repo::start_run(
            &mut tx, run_id, workspace, domain, trigger, deep, None, None,
        )
        .await
        .map_err(map_db("domain"))?;

        for check in &evaluation.checks {
            let check_id = DnsCheckId::new();
            repo::insert_check(
                &mut tx,
                &repo::NewDnsCheck {
                    id: check_id,
                    workspace_id: workspace,
                    domain_id: domain,
                    run_id,
                    record_kind: check.record_kind.clone(),
                    expectation_id: check.expectation_id,
                    status: check.status.clone(),
                    observed_value: check.observed_value.clone(),
                    observed_records: check.observed_records.clone(),
                    observed_ttl_seconds: None,
                    parse_tree: check.parse_tree.clone(),
                    resolver_count: check.resolver_count,
                    resolver_agreement: check.resolver_agreement,
                    changed_from_previous: false,
                },
            )
            .await
            .map_err(map_db("domain"))?;

            for finding in &check.findings {
                repo::insert_finding(
                    &mut tx,
                    &repo::NewFinding {
                        id: repo::DnsFindingId::new(),
                        workspace_id: workspace,
                        dns_check_id: check_id,
                        domain_id: domain,
                        code: finding.code.to_owned(),
                        severity: severity_of(finding.code, &catalogue_rows).to_owned(),
                        advisory: finding.advisory,
                        detail: Some(finding.detail.clone()),
                        data: finding.data.clone(),
                        remediation: fix_of(finding.code, &catalogue_rows)
                            .map(|fix| serde_json::json!({ "why": fix })),
                    },
                )
                .await
                .map_err(map_db("domain"))?;
            }
        }

        let resolvers_used: Vec<String> = observed
            .spf
            .consensus
            .as_ref()
            .map(|consensus| {
                consensus
                    .answers
                    .iter()
                    .map(|answer| answer.resolver.clone())
                    .collect()
            })
            .unwrap_or_default();

        repo::finish_run(
            &mut tx,
            workspace,
            run_id,
            evaluation.tally,
            &resolvers_used,
            &serde_json::json!({ "disagreement": observed.has_disagreement() }),
            true,
            now,
        )
        .await
        .map_err(map_db("domain"))?;

        repo::record_check_result(
            &mut tx,
            workspace,
            domain,
            run_id,
            evaluation.tally.verdict(),
            now,
        )
        .await
        .map_err(map_db("domain"))?;

        // Step the cadence ladder, and drop out of the fast rung the moment
        // everything agrees — that is what keeps 200 domains from hammering
        // public resolvers into rate-limiting us.
        let settled = evaluation.tally.fail == 0 && !observed.has_disagreement();
        let next_rung = if settled {
            repo::CheckCadence::Slow
        } else if row.check_cadence_until.is_some_and(|until| until > now) {
            row.check_cadence
        } else {
            repo::CheckCadence::Medium
        };
        let interval = cadence::interval(next_rung)
            .unwrap_or(Duration::seconds(cadence::SLOW_INTERVAL_SECONDS));
        repo::set_cadence(
            &mut tx,
            workspace,
            domain,
            next_rung,
            row.check_cadence_until,
            now + interval,
        )
        .await
        .map_err(map_db("domain"))?;

        commit(tx).await.map_err(map_db("domain"))?;

        Ok(VerificationResult {
            run_id,
            overall: evaluation.tally.verdict(),
            tally: evaluation.tally,
            findings: evaluation
                .checks
                .into_iter()
                .flat_map(|check| check.findings)
                .collect(),
            resolvers_used,
        })
    }

    /// The generated record table for one domain.
    pub async fn records(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        domain: DomainId,
    ) -> Result<Vec<repo::RecordExpectationRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        repo::expectations(&mut conn, workspace, domain)
            .await
            .map_err(map_db("domain"))
    }

    /// The domain matrix, worst first.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        status: Option<repo::DomainStatus>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<repo::DomainRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        repo::list(&mut conn, workspace, status, query, limit.clamp(1, 200))
            .await
            .map_err(map_db("domain"))
    }

    /// One domain.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        domain: DomainId,
    ) -> Result<repo::DomainRow, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        repo::find(&mut conn, workspace, domain)
            .await
            .map_err(map_db("domain"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such domain"))
    }

    /// Failures grouped by cause across every domain in the workspace.
    pub async fn failures_by_cause(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        since: DateTime<Utc>,
    ) -> Result<Vec<(String, i64)>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("domain"))?;
        repo::failures_by_cause(&mut conn, workspace, since)
            .await
            .map_err(map_db("domain"))
    }
}

// ── evaluation ──────────────────────────────────────────────────────────────

/// One record kind's evaluation, before it is written.
#[derive(Debug, Clone)]
pub struct CheckDraft {
    /// The catalogue key.
    pub record_kind: String,
    /// The expectation this was measured against.
    pub expectation_id: Option<repo::RecordExpectationId>,
    /// The verdict.
    pub status: String,
    /// The record as found.
    pub observed_value: Option<String>,
    /// Every answer.
    pub observed_records: Vec<String>,
    /// Structured parse output.
    pub parse_tree: serde_json::Value,
    /// How many resolvers answered.
    pub resolver_count: i16,
    /// How many agreed.
    pub resolver_agreement: i16,
    /// What was wrong.
    pub findings: Vec<catalogue::Finding>,
}

/// Everything one sweep concluded.
#[derive(Debug, Clone, Default)]
pub struct Evaluation {
    /// One draft per record kind.
    pub checks: Vec<CheckDraft>,
    /// Severity tallies across every finding.
    pub tally: repo::SeverityTally,
}

/// Turn observed DNS into checks and findings.
///
/// Pure: no clock, no socket, no database. Every branch here is testable with a
/// literal record string, which is what makes the failure catalogue reviewable.
#[must_use]
pub fn evaluate(
    domain: &repo::DomainRow,
    expectations: &[repo::RecordExpectationRow],
    observed: &DomainRecords,
    catalogue_rows: &[repo::FindingCodeRow],
) -> Evaluation {
    let mut evaluation = Evaluation::default();

    evaluation
        .checks
        .push(evaluate_spf(domain, expectations, &observed.spf));

    for (selector, fetch) in &observed.dkim {
        evaluation.checks.push(evaluate_dkim(selector, fetch));
    }

    evaluation.checks.push(evaluate_dmarc(&observed.dmarc));

    if observed.mx.is_empty() && observed.mx_error.is_none() {
        evaluation.checks.push(CheckDraft {
            record_kind: "mx".to_owned(),
            expectation_id: None,
            status: "fail".to_owned(),
            observed_value: None,
            observed_records: Vec::new(),
            parse_tree: serde_json::json!({}),
            resolver_count: 0,
            resolver_agreement: 0,
            findings: vec![catalogue::Finding {
                code: "mx.missing",
                detail: format!(
                    "{} publishes no MX record, so bounces and replies to this domain are \
                     lost.",
                    domain.domain
                ),
                data: serde_json::json!({}),
                advisory: false,
            }],
        });
    }

    for check in &mut evaluation.checks {
        for finding in &check.findings {
            let severity = severity_of(finding.code, catalogue_rows);
            if !is_muted(finding.code, catalogue_rows) {
                evaluation.tally.record(severity);
            }
        }
    }
    evaluation
}

/// Evaluate the SPF record.
#[allow(
    clippy::too_many_lines,
    reason = "the SPF finding table as one exhaustive sequence of checks; each branch names a distinct catalogue code and reads as a checklist"
)]
fn evaluate_spf(
    domain: &repo::DomainRow,
    expectations: &[repo::RecordExpectationRow],
    fetch: &RecordFetch,
) -> CheckDraft {
    let mut findings = Vec::new();
    let mut parse_tree = serde_json::json!({});
    let mut status = "pass";

    if let Some(finding) = catalogue::detect_two_spf_records(&fetch.name, &fetch.values) {
        findings.push(finding);
        status = "fail";
    } else if let Some(value) = fetch.single() {
        if let Some(finding) = catalogue::detect_literal_quotes(&fetch.name, value) {
            findings.push(finding);
            status = "warn";
        }
        match spf::parse(value) {
            Ok(record) => {
                let terms = record.dns_terms();
                parse_tree = serde_json::json!({
                    "dns_terms": terms,
                    "limit": spf::DNS_TERM_LIMIT,
                    "expansion": record.terms.iter()
                        .filter(|t| t.costs_lookup())
                        .map(|t| serde_json::json!({ "term": t.raw, "cost": 1 }))
                        .collect::<Vec<_>>(),
                });
                if record.over_limit() {
                    findings.push(catalogue::Finding {
                        code: "spf.lookup_limit_exceeded",
                        detail: format!(
                            "This record needs {terms} DNS-term lookups; RFC 7208 allows \
                             {}. Every receiver treats that as permerror.",
                            spf::DNS_TERM_LIMIT
                        ),
                        data: parse_tree.clone(),
                        advisory: false,
                    });
                    status = "fail";
                } else if terms >= spf::DNS_TERM_WARN_AT {
                    findings.push(catalogue::Finding {
                        code: "spf.lookup_limit_near",
                        detail: format!(
                            "{terms} of {} permitted DNS-term lookups are used. One more \
                             include will break SPF entirely.",
                            spf::DNS_TERM_LIMIT
                        ),
                        data: parse_tree.clone(),
                        advisory: false,
                    });
                    status = "warn";
                }
                if record.is_plus_all() {
                    findings.push(catalogue::Finding {
                        code: "spf.plus_all",
                        detail: "This record ends with +all, which authorises every host on \
                                 the internet to send as this domain."
                            .to_owned(),
                        data: serde_json::json!({ "record": value }),
                        advisory: false,
                    });
                    status = "fail";
                }
                if record.uses_ptr() {
                    findings.push(catalogue::Finding {
                        code: "spf.ptr_mechanism",
                        detail: "This record uses the ptr mechanism, which RFC 7208 \
                                 deprecates and several receivers ignore or penalise."
                            .to_owned(),
                        data: serde_json::json!({ "record": value }),
                        advisory: false,
                    });
                    if status == "pass" {
                        status = "warn";
                    }
                }
                // Compare against what we generated, if we generated one.
                if let Some(expected) = expectations
                    .iter()
                    .find(|expectation| expectation.record_kind == "spf")
                    && let Some(finding) =
                        catalogue::detect_value_differs(&fetch.name, &expected.value, value)
                {
                    findings.push(finding);
                    if status == "pass" {
                        status = "warn";
                    }
                }
            }
            Err(error) => {
                findings.push(catalogue::Finding {
                    code: "spf.permerror",
                    detail: format!(
                        "The SPF record at {} could not be parsed ({error}). Receivers treat \
                         that as no SPF at all.",
                        fetch.name
                    ),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                status = "fail";
            }
        }
    } else {
        findings.push(catalogue::Finding {
            code: "spf.missing",
            detail: format!(
                "{} publishes no SPF record, so receivers have nothing to check the sending \
                 IP against.",
                domain.domain
            ),
            data: serde_json::json!({}),
            advisory: false,
        });
        status = "fail";
    }

    if findings.is_empty() {
        findings.push(catalogue::Finding {
            code: "spf.pass",
            detail: "A single valid SPF record was found, within the DNS-term budget.".to_owned(),
            data: parse_tree.clone(),
            advisory: false,
        });
    }

    let (count, agreement) = resolver_counts(fetch);
    CheckDraft {
        record_kind: "spf".to_owned(),
        expectation_id: expectations
            .iter()
            .find(|expectation| expectation.record_kind == "spf")
            .map(|expectation| expectation.id),
        status: status.to_owned(),
        observed_value: fetch.single().map(str::to_owned),
        observed_records: fetch.values.clone(),
        parse_tree,
        resolver_count: count,
        resolver_agreement: agreement,
        findings,
    }
}

/// Evaluate one DKIM selector.
#[allow(
    clippy::too_many_lines,
    reason = "the DKIM finding table as one exhaustive sequence of checks; each branch \
              names a distinct catalogue code and reads as a checklist"
)]
fn evaluate_dkim(selector: &str, fetch: &RecordFetch) -> CheckDraft {
    let mut findings = Vec::new();
    let mut status = "pass";

    match fetch.single() {
        None if fetch.values.is_empty() => {
            findings.push(catalogue::Finding {
                code: "dkim.selector_not_published",
                detail: format!(
                    "The selector {selector} has no TXT record, so every signature this \
                     domain makes will fail verification."
                ),
                data: serde_json::json!({ "selector": selector, "name": fetch.name }),
                advisory: false,
            });
            status = "fail";
        }
        None => {
            findings.push(catalogue::Finding {
                code: "dkim.key_truncated",
                detail: format!(
                    "The selector {selector} answered with {} separate records rather than \
                     one; a long TXT value must be split into quoted strings within a \
                     single record, not into several records.",
                    fetch.values.len()
                ),
                data: serde_json::json!({ "records": fetch.values }),
                advisory: false,
            });
            status = "fail";
        }
        Some(value) => {
            let tags = parse_dkim_tags(value);
            let public = tags
                .iter()
                .find(|(key, _)| key == "p")
                .map(|(_, value)| value.clone())
                .unwrap_or_default();
            if public.is_empty() {
                findings.push(catalogue::Finding {
                    code: "dkim.revoked_empty_p",
                    detail: format!(
                        "The record at {selector} has an empty p= tag, which means the key is \
                         revoked. Signatures with this selector will fail."
                    ),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                status = "fail";
            }
            if tags
                .iter()
                .any(|(key, value)| key == "t" && value.contains('y'))
            {
                findings.push(catalogue::Finding {
                    code: "dkim.testing_mode",
                    detail: "This selector publishes t=y, which tells receivers to treat the \
                             domain as testing and may make them ignore signature failures."
                        .to_owned(),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                if status == "pass" {
                    status = "warn";
                }
            }
            if tags
                .iter()
                .any(|(key, value)| key == "h" && value.to_lowercase().contains("sha1"))
            {
                findings.push(catalogue::Finding {
                    code: "dkim.sha1_permitted",
                    detail: "The h= tag permits sha1, which several receivers no longer \
                             accept."
                        .to_owned(),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                if status == "pass" {
                    status = "warn";
                }
            }
            if findings.is_empty() {
                findings.push(catalogue::Finding {
                    code: "dkim.pass",
                    detail: format!("Selector {selector} resolves to a parseable public key."),
                    data: serde_json::json!({ "selector": selector }),
                    advisory: false,
                });
            }
        }
    }

    let (count, agreement) = resolver_counts(fetch);
    CheckDraft {
        record_kind: "dkim".to_owned(),
        expectation_id: None,
        status: status.to_owned(),
        observed_value: fetch.single().map(str::to_owned),
        observed_records: fetch.values.clone(),
        parse_tree: serde_json::json!({ "selector": selector }),
        resolver_count: count,
        resolver_agreement: agreement,
        findings,
    }
}

/// Evaluate the DMARC record.
fn evaluate_dmarc(fetch: &RecordFetch) -> CheckDraft {
    let mut findings = Vec::new();
    let mut status = "pass";
    let mut parse_tree = serde_json::json!({});

    match fetch.single() {
        None => {
            findings.push(catalogue::Finding {
                code: "dmarc.missing",
                detail: format!(
                    "No DMARC record at {}. Bulk-sender requirements now require one.",
                    fetch.name
                ),
                data: serde_json::json!({}),
                advisory: false,
            });
            status = "fail";
        }
        Some(value) => {
            let tags = parse_dkim_tags(value);
            let policy = tags
                .iter()
                .find(|(key, _)| key == "p")
                .map(|(_, value)| value.clone());
            let rua = tags.iter().any(|(key, _)| key == "rua");
            parse_tree = serde_json::json!({ "policy": policy, "has_rua": rua });

            if policy.is_none() {
                findings.push(catalogue::Finding {
                    code: "dmarc.parse_error",
                    detail: "The DMARC record has no p= tag, so receivers ignore it entirely."
                        .to_owned(),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                status = "fail";
            } else if policy.as_deref() == Some("none") {
                findings.push(catalogue::Finding {
                    code: "dmarc.policy_none",
                    detail: "The policy is p=none, so nothing is enforced. That is the right \
                             starting point and not a destination."
                        .to_owned(),
                    data: parse_tree.clone(),
                    advisory: false,
                });
                status = "warn";
            }
            if !rua {
                findings.push(catalogue::Finding {
                    code: "dmarc.no_rua",
                    detail: "There is no rua= address, so nothing reports who is sending as \
                             this domain and the policy ladder has no evidence to advance on."
                        .to_owned(),
                    data: parse_tree.clone(),
                    advisory: false,
                });
                if status == "pass" {
                    status = "warn";
                }
            }
            // RFC 9989 removed pct=. A record still carrying it is not doing
            // the partial rollout it appears to be doing.
            if tags.iter().any(|(key, _)| key == "pct") {
                findings.push(catalogue::Finding {
                    code: "dmarc.pct_tag_removed_in_9989",
                    detail: "This record uses pct=, which RFC 9989 removed. Receivers \
                             implementing 9989 ignore it, so the rollout is not partial in \
                             the way it appears."
                        .to_owned(),
                    data: serde_json::json!({ "record": value }),
                    advisory: false,
                });
                if status == "pass" {
                    status = "warn";
                }
            }
            if findings.is_empty() {
                findings.push(catalogue::Finding {
                    code: "dmarc.pass",
                    detail: "A valid DMARC record was found.".to_owned(),
                    data: parse_tree.clone(),
                    advisory: false,
                });
            }
        }
    }

    let (count, agreement) = resolver_counts(fetch);
    CheckDraft {
        record_kind: "dmarc".to_owned(),
        expectation_id: None,
        status: status.to_owned(),
        observed_value: fetch.single().map(str::to_owned),
        observed_records: fetch.values.clone(),
        parse_tree,
        resolver_count: count,
        resolver_agreement: agreement,
        findings,
    }
}

/// Split a `k=v; k=v` tag list.
fn parse_dkim_tags(value: &str) -> Vec<(String, String)> {
    value
        .split(';')
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            Some((
                key.trim().to_lowercase(),
                value.trim().trim_matches('"').to_owned(),
            ))
        })
        .collect()
}

/// How many resolvers answered, and how many agreed.
///
/// Rendered as `Propagating · 2 of 3 resolvers see it`, never as an error: a
/// record that has not propagated everywhere yet is a wait, not a fault.
fn resolver_counts(fetch: &RecordFetch) -> (i16, i16) {
    let Some(consensus) = fetch.consensus.as_ref() else {
        return (0, 0);
    };
    let answered = consensus
        .answers
        .iter()
        .filter(|answer| answer.error.is_none())
        .count();
    let count = i16::try_from(answered).unwrap_or(i16::MAX);
    let agreement = if consensus.disagreement {
        count.saturating_sub(1).max(0)
    } else {
        count
    };
    (count, agreement)
}

/// The severity this workspace has in force for a code.
fn severity_of<'a>(code: &str, catalogue_rows: &'a [repo::FindingCodeRow]) -> &'a str {
    catalogue_rows
        .iter()
        .find(|row| row.code == code)
        .map_or("warn", |row| row.severity.as_str())
}

/// The remediation string for a code.
fn fix_of(code: &str, catalogue_rows: &[repo::FindingCodeRow]) -> Option<String> {
    catalogue_rows
        .iter()
        .find(|row| row.code == code)
        .and_then(|row| row.fix.clone())
}

/// Has the workspace muted this code?
fn is_muted(code: &str, catalogue_rows: &[repo::FindingCodeRow]) -> bool {
    catalogue_rows
        .iter()
        .find(|row| row.code == code)
        .is_some_and(|row| row.muted)
}

/// Lowercase, strip a trailing dot, reject anything that is not a hostname.
fn normalise_domain(input: &str) -> Result<String, DomainError> {
    let trimmed = input.trim().trim_end_matches('.').to_lowercase();
    let valid = trimmed.len() >= 3
        && trimmed.len() <= 253
        && trimmed.contains('.')
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if !valid {
        return Err(DomainError::field(
            "/domain",
            "invalid_domain",
            "Enter a domain name, e.g. acme.com.",
        ));
    }
    Ok(trimmed)
}

/// The registrable domain (eTLD+1).
///
/// A two-label approximation with the common multi-label public suffixes
/// handled explicitly. The bundled Public Suffix List belongs in `tp-domain`
/// and is **never fetched at runtime**; until it lands there this covers the
/// suffixes that actually appear in this product's traffic, and it is
/// deliberately conservative: over-returning a longer name is safe for the
/// DMARC tree walk, which walks upward anyway.
///
/// INTEGRATION NOTE: replace the body with the PSL lookup when
/// `tp_domain::deliverability` grows one. The signature does not change.
#[must_use]
pub fn registrable_domain(domain: &str) -> String {
    const MULTI_LABEL_SUFFIXES: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
        "co.za", "com.br", "co.jp", "or.jp", "ne.jp", "com.mx", "co.in", "com.sg", "com.hk",
    ];
    let labels: Vec<&str> = domain.split('.').collect();
    let take = if MULTI_LABEL_SUFFIXES
        .iter()
        .any(|suffix| domain.ends_with(&format!(".{suffix}")))
    {
        3
    } else {
        2
    };
    if labels.len() <= take {
        return domain.to_owned();
    }
    labels
        .get(labels.len().saturating_sub(take)..)
        .map_or_else(|| domain.to_owned(), |tail| tail.join("."))
}

/// Commit a transaction, mapping sqlx's own error into the persistence error
/// the rest of this module speaks.
///
/// `Transaction::commit` returns `sqlx::Error` rather than `DbError`, and a
/// commit failure is exactly as much a storage failure as any statement in it.
async fn commit(tx: sqlx::Transaction<'static, sqlx::Postgres>) -> Result<(), tp_db::DbError> {
    tx.commit().await.map_err(tp_db::DbError::from)
}

/// Turn a persistence failure into a domain error without leaking SQL.
fn map_db(resource: &'static str) -> impl Fn(tp_db::DbError) -> DomainError {
    move |error| match error {
        tp_db::DbError::NotFound { .. } => {
            DomainError::whole_request("not_found", format!("no such {resource}"))
        }
        tp_db::DbError::Conflict { .. } => {
            DomainError::whole_request("conflict", format!("that {resource} already exists"))
        }
        other => DomainError::whole_request("storage_failed", other.to_string()),
    }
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

    // ── SPF parsing and the term budget ─────────────────────────────────────

    #[test]
    fn a_record_that_does_not_start_with_the_version_is_not_spf() {
        assert_eq!(
            spf::parse("google-site-verification=abc"),
            Err(spf::ParseError::NotSpf)
        );
        assert!(spf::parse("v=spf1 -all").is_ok());
        assert!(
            spf::parse("V=SPF1 -all").is_ok(),
            "the version tag is case-insensitive"
        );
    }

    #[test]
    fn only_the_six_dns_term_mechanisms_cost_a_lookup() {
        let record = spf::parse(
            "v=spf1 ip4:1.2.3.0/24 ip6:2001:db8::/32 include:a.example a:mail.example \
             mx ptr exists:%{i}.example -all",
        )
        .unwrap();
        // include, a, mx, ptr, exists = 5. ip4, ip6 and all cost nothing, which
        // is exactly why flattening an include into ip4: ranges is the fix.
        assert_eq!(record.dns_terms(), 5);
        assert!(!record.over_limit());
    }

    #[test]
    fn eleven_lookups_is_over_the_rfc_limit() {
        let includes = (0..11)
            .map(|n| format!("include:s{n}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        let record = spf::parse(&format!("v=spf1 {includes} -all")).unwrap();
        assert_eq!(record.dns_terms(), 11);
        assert!(record.over_limit());
    }

    #[test]
    fn plus_all_and_ptr_are_both_detected() {
        let record = spf::parse("v=spf1 ptr +all").unwrap();
        assert!(record.is_plus_all());
        assert!(record.uses_ptr());
        let strict = spf::parse("v=spf1 -all").unwrap();
        assert!(!strict.is_plus_all());
        assert!(!strict.uses_ptr());
    }

    // ── the merge that never replaces ───────────────────────────────────────

    #[test]
    fn merging_keeps_every_mechanism_the_existing_record_authorises() {
        // The failure this prevents: overwriting an SPF record breaks the
        // operator's other mail, silently, and every registrar guide tells them
        // to do exactly that.
        let existing = spf::parse("v=spf1 include:mailchimp.com ip4:198.51.100.7 ~all").unwrap();
        let merged = spf::merge(
            Some(&existing),
            &["include:_spf.google.com".to_owned()],
            None,
        );
        assert!(merged.value.contains("include:mailchimp.com"));
        assert!(merged.value.contains("ip4:198.51.100.7"));
        assert!(merged.value.contains("include:_spf.google.com"));
        assert_eq!(merged.kept.len(), 2);
        assert_eq!(merged.added, vec!["include:_spf.google.com"]);
        assert!(merged.had_existing);
    }

    #[test]
    fn merging_produces_exactly_one_record_with_exactly_one_all() {
        let existing = spf::parse("v=spf1 include:a.example -all").unwrap();
        let merged = spf::merge(Some(&existing), &["include:b.example".to_owned()], None);
        assert_eq!(merged.value.matches("v=spf1").count(), 1);
        assert_eq!(merged.value.matches("all").count(), 1);
        assert!(
            merged.value.ends_with("-all"),
            "an operator who chose -all chose it deliberately; got {}",
            merged.value
        );
    }

    #[test]
    fn merging_does_not_duplicate_a_mechanism_that_is_already_there() {
        let existing = spf::parse("v=spf1 include:_spf.google.com ~all").unwrap();
        let merged = spf::merge(
            Some(&existing),
            &["include:_spf.google.com".to_owned()],
            None,
        );
        assert_eq!(merged.value.matches("_spf.google.com").count(), 1);
        assert!(merged.added.is_empty());
    }

    #[test]
    fn matching_a_mechanism_is_case_insensitive_because_dns_names_are() {
        let existing = spf::parse("v=spf1 include:_SPF.Google.COM ~all").unwrap();
        let merged = spf::merge(
            Some(&existing),
            &["include:_spf.google.com".to_owned()],
            None,
        );
        assert!(
            merged.added.is_empty(),
            "a differently-cased include is the same include"
        );
    }

    #[test]
    fn merging_into_nothing_produces_a_record_with_the_default_soft_fail() {
        let merged = spf::merge(None, &["include:_spf.google.com".to_owned()], None);
        assert_eq!(merged.value, "v=spf1 include:_spf.google.com ~all");
        assert!(!merged.had_existing);
        assert!(merged.kept.is_empty());
    }

    #[test]
    fn a_merge_that_would_exceed_the_lookup_limit_says_so_rather_than_publishing() {
        let existing = spf::parse(&format!(
            "v=spf1 {} ~all",
            (0..10)
                .map(|n| format!("include:s{n}.example"))
                .collect::<Vec<_>>()
                .join(" ")
        ))
        .unwrap();
        let merged = spf::merge(Some(&existing), &["include:one.more".to_owned()], None);
        assert_eq!(merged.dns_terms, 11);
        assert!(
            merged.over_limit,
            "publishing this would make SPF permerror at every receiver"
        );
    }

    #[test]
    fn merge_preserves_term_order_because_order_is_semantic_in_spf() {
        let existing = spf::parse("v=spf1 ip4:10.0.0.1 include:first.example ~all").unwrap();
        let merged = spf::merge(
            Some(&existing),
            &["include:second.example".to_owned()],
            None,
        );
        let first = merged.value.find("first.example").unwrap();
        let second = merged.value.find("second.example").unwrap();
        let ip = merged.value.find("10.0.0.1").unwrap();
        assert!(ip < first && first < second);
    }

    #[test]
    fn an_explicit_qualifier_overrides_the_existing_one() {
        let existing = spf::parse("v=spf1 include:a.example ~all").unwrap();
        let merged = spf::merge(Some(&existing), &[], Some('-'));
        assert!(merged.value.ends_with("-all"));
    }

    #[test]
    fn a_long_value_is_split_into_valid_character_strings() {
        let long = format!("v=spf1 {} ~all", "ip4:198.51.100.0/24 ".repeat(30));
        let chunks = spf::split(&long);
        assert!(chunks.len() > 1);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.len() <= spf::TXT_STRING_MAX)
        );
        assert_eq!(chunks.concat(), long);
    }

    // ── record generation ───────────────────────────────────────────────────

    fn inputs(preset: records::Preset) -> records::Inputs {
        records::Inputs {
            domain: "acme.com".to_owned(),
            preset,
            existing_spf: None,
            spf_qualifier: None,
            dkim: None,
            tenant_token: None,
            dmarc_rua: Some("dmarc@acme.com".to_owned()),
            dmarc_policy: "none".to_owned(),
            tracking: None,
            tls_rpt_rua: None,
        }
    }

    #[test]
    fn google_generates_its_five_mx_hosts_and_its_include() {
        let generated = records::generate(&inputs(records::Preset::GoogleWorkspace));
        let mx: Vec<_> = generated.iter().filter(|r| r.dns_type == "MX").collect();
        assert_eq!(mx.len(), 5);
        assert!(mx.iter().all(|record| record.mx_priority.is_some()));
        let spf = generated.iter().find(|r| r.record_kind == "spf").unwrap();
        assert!(spf.value.contains("include:_spf.google.com"));
        assert_eq!(spf.merge_policy, "merge", "SPF is merged, never replaced");
    }

    #[test]
    fn microsoft_without_a_tenant_token_generates_no_mx_and_no_dkim_cnames() {
        // We never invent an MX we cannot know: a generated record that is
        // wrong is worse than an absent one, because the operator publishes it.
        let generated = records::generate(&inputs(records::Preset::Microsoft365));
        assert!(generated.iter().all(|record| record.dns_type != "MX"));
        assert!(
            generated
                .iter()
                .all(|record| record.record_kind != "dkim_cname")
        );
        let spf = generated.iter().find(|r| r.record_kind == "spf").unwrap();
        assert!(spf.value.contains("spf.protection.outlook.com"));
    }

    #[test]
    fn microsoft_with_a_tenant_token_generates_both_dkim_cnames_not_one() {
        // One alone signs nothing and looks correct, which is the exact trap
        // the catalogue names.
        let mut with_token = inputs(records::Preset::Microsoft365);
        with_token.tenant_token = Some("acme-com".to_owned());
        let generated = records::generate(&with_token);
        let cnames: Vec<_> = generated
            .iter()
            .filter(|record| record.record_kind == "dkim_cname")
            .collect();
        assert_eq!(cnames.len(), 2);
        assert!(cnames[0].host.starts_with("selector1._domainkey."));
        assert!(cnames[1].host.starts_with("selector2._domainkey."));
        assert!(generated.iter().any(|record| record.dns_type == "MX"));
    }

    #[test]
    fn the_other_preset_invents_no_mx_and_no_include() {
        let generated = records::generate(&inputs(records::Preset::Other));
        assert!(generated.iter().all(|record| record.dns_type != "MX"));
        let spf = generated.iter().find(|r| r.record_kind == "spf").unwrap();
        assert_eq!(spf.value, "v=spf1 ~all");
    }

    #[test]
    fn generation_merges_rather_than_replacing_an_existing_spf_record() {
        let mut with_existing = inputs(records::Preset::GoogleWorkspace);
        with_existing.existing_spf = Some(spf::parse("v=spf1 include:sendgrid.net -all").unwrap());
        let generated = records::generate(&with_existing);
        let spf = generated.iter().find(|r| r.record_kind == "spf").unwrap();
        assert!(spf.value.contains("include:sendgrid.net"));
        assert!(spf.value.contains("include:_spf.google.com"));
        assert!(spf.value.ends_with("-all"));
    }

    #[test]
    fn every_host_is_fully_qualified_never_the_registrar_at_shorthand() {
        // Half the catalogue's failures come from `@` and from fully-qualified
        // names typed into a field that appends the zone. We always emit the
        // FQDN and let the UI say what to paste.
        let mut all = inputs(records::Preset::GoogleWorkspace);
        all.dkim = Some(("tp1".to_owned(), "v=DKIM1; k=rsa; p=AAAA".to_owned()));
        for record in records::generate(&all) {
            assert!(!record.host.contains('@'), "{} used @", record.record_kind);
            assert!(
                record.host.ends_with("acme.com"),
                "{} was not fully qualified: {}",
                record.record_kind,
                record.host
            );
        }
    }

    #[test]
    fn the_generated_dmarc_never_carries_the_removed_pct_tag() {
        let generated = records::generate(&inputs(records::Preset::GoogleWorkspace));
        let dmarc = generated.iter().find(|r| r.record_kind == "dmarc").unwrap();
        assert!(!dmarc.value.contains("pct="), "RFC 9989 removed pct=");
        assert!(dmarc.value.contains("rua=mailto:dmarc@acme.com"));
    }

    // ── the failure catalogue ───────────────────────────────────────────────

    #[test]
    fn a_doubled_record_name_is_detected_and_named() {
        let finding = catalogue::detect_doubled_name(
            "selector1._domainkey.acme.com",
            "acme.com",
            false,
            &["v=DKIM1; p=AAAA".to_owned()],
        )
        .expect("a record at the doubled name is the whole point of the extra query");
        assert_eq!(finding.code, "ns.doubled_name");
        assert!(
            finding
                .detail
                .contains("selector1._domainkey.acme.com.acme.com")
        );
        assert!(!finding.advisory);
    }

    #[test]
    fn a_record_present_at_the_right_name_is_not_reported_as_doubled() {
        assert!(
            catalogue::detect_doubled_name("x.acme.com", "acme.com", true, &["v=x".to_owned()])
                .is_none()
        );
        assert!(catalogue::detect_doubled_name("x.acme.com", "acme.com", false, &[]).is_none());
    }

    #[test]
    fn an_ns_delegation_mismatch_is_detected() {
        let finding = catalogue::detect_ns_delegation_mismatch(
            "acme.com",
            &[
                "ns1.registrar.example".to_owned(),
                "ns2.registrar.example".to_owned(),
            ],
            &["kate.ns.cloudflare.com".to_owned()],
        )
        .expect("records written at the configured host are not the ones the internet reads");
        assert_eq!(finding.code, "ns.delegation_mismatch");
        assert!(finding.detail.contains("acme.com"));
    }

    #[test]
    fn a_matching_delegation_produces_no_finding_and_tolerates_trailing_dots() {
        assert!(
            catalogue::detect_ns_delegation_mismatch(
                "acme.com",
                &["Kate.NS.Cloudflare.com.".to_owned()],
                &["kate.ns.cloudflare.com".to_owned()],
            )
            .is_none()
        );
    }

    #[test]
    fn an_unknown_delegation_is_not_guessed_at() {
        // No parent NS answer means we could not ask, which is not a finding.
        assert!(
            catalogue::detect_ns_delegation_mismatch("acme.com", &[], &["x".to_owned()]).is_none()
        );
    }

    #[test]
    fn two_spf_records_are_detected_and_the_message_says_spf_is_failing_now() {
        let finding = catalogue::detect_two_spf_records(
            "acme.com",
            &[
                "v=spf1 include:a.example ~all".to_owned(),
                "v=spf1 include:b.example ~all".to_owned(),
                "google-site-verification=xyz".to_owned(),
            ],
        )
        .expect("two v=spf1 records is a permerror");
        assert_eq!(finding.code, "spf.multiple_records");
        assert!(finding.detail.contains("failing entirely"));
    }

    #[test]
    fn one_spf_record_beside_other_txt_records_is_fine() {
        assert!(
            catalogue::detect_two_spf_records(
                "acme.com",
                &[
                    "v=spf1 include:a.example ~all".to_owned(),
                    "google-site-verification=xyz".to_owned(),
                    "MS=ms12345".to_owned(),
                ],
            )
            .is_none()
        );
    }

    #[test]
    fn a_proxied_tracking_cname_is_definite_when_the_hostname_names_the_proxy() {
        let finding = catalogue::detect_proxied_tracking_cname(
            "link.acme.com",
            &["acme.com.cdn.cloudflare.net.".to_owned()],
            &[],
            catalogue::PROXY_HOSTNAME_SUFFIXES,
            &[],
        )
        .expect("a CNAME to a known proxy hostname is definite");
        assert_eq!(finding.code, "tracking.cname_proxied");
        assert!(!finding.advisory, "a hostname match is not a guess");
    }

    #[test]
    fn an_address_range_match_is_advisory_so_a_stale_list_asks_rather_than_fails() {
        let finding = catalogue::detect_proxied_tracking_cname(
            "link.acme.com",
            &[],
            &["104.16.0.5".parse().unwrap()],
            &[],
            &[("104.16.0.0".parse().unwrap(), 13, "a CDN")],
        )
        .expect("an address inside a bundled range is worth raising");
        assert!(
            finding.advisory,
            "the range list ships with releases and can be stale; it must produce a \
             question, not a false failure"
        );
        assert!(finding.detail.contains("104.16.0.5"));
    }

    #[test]
    fn an_ordinary_answer_is_not_flagged_as_proxied() {
        assert!(
            catalogue::detect_proxied_tracking_cname(
                "link.acme.com",
                &["tracking.outhey.example.".to_owned()],
                &["203.0.113.9".parse().unwrap()],
                catalogue::PROXY_HOSTNAME_SUFFIXES,
                &[("104.16.0.0".parse().unwrap(), 13, "a CDN")],
            )
            .is_none()
        );
    }

    #[test]
    fn stored_literal_quotes_are_detected() {
        let finding = catalogue::detect_literal_quotes("acme.com", "\"v=spf1 ~all\"")
            .expect("some DNS hosts store the quotes");
        assert_eq!(finding.code, "ns.literal_quotes_stored");
        assert!(catalogue::detect_literal_quotes("acme.com", "v=spf1 ~all").is_none());
    }

    #[test]
    fn a_value_difference_reports_the_first_differing_character() {
        let finding = catalogue::detect_value_differs(
            "acme.com",
            "v=spf1 include:a.example ~all",
            "v=spf1 include:b.example ~all",
        )
        .expect("the values differ");
        assert_eq!(finding.data["first_difference_at"], 15);
        assert!(catalogue::detect_value_differs("acme.com", "same", "same").is_none());
    }

    #[test]
    fn a_trailing_space_difference_is_surfaced_because_it_is_invisible() {
        let finding =
            catalogue::detect_value_differs("acme.com", "v=spf1 ~all", "v=spf1 ~all ").unwrap();
        assert_eq!(finding.data["observed_has_trailing_space"], true);
        assert_eq!(finding.data["expected_has_trailing_space"], false);
    }

    // ── cadence ─────────────────────────────────────────────────────────────

    #[test]
    fn the_cadence_ladder_steps_down_over_time() {
        use tp_db::repo::domain::CheckCadence;
        assert_eq!(cadence::rung_for(0), CheckCadence::Fast);
        assert_eq!(cadence::rung_for(9), CheckCadence::Fast);
        assert_eq!(cadence::rung_for(10), CheckCadence::Medium);
        assert_eq!(cadence::rung_for(59), CheckCadence::Medium);
        assert_eq!(cadence::rung_for(60), CheckCadence::Slow);
        assert_eq!(cadence::rung_for(100_000), CheckCadence::Slow);
    }

    #[test]
    fn a_paused_domain_has_no_interval_at_all() {
        use tp_db::repo::domain::CheckCadence;
        assert_eq!(cadence::interval(CheckCadence::Paused), None);
        assert!(cadence::interval(CheckCadence::Fast).is_some());
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    #[test]
    fn a_domain_is_normalised_and_a_non_domain_is_refused() {
        assert_eq!(normalise_domain("  ACME.com. ").unwrap(), "acme.com");
        assert!(normalise_domain("acme").is_err());
        assert!(normalise_domain("ac me.com").is_err());
        assert!(normalise_domain("-acme.com").is_err());
        assert!(normalise_domain("acme-.com").is_err());
    }

    #[test]
    fn the_registrable_domain_handles_multi_label_public_suffixes() {
        assert_eq!(registrable_domain("mail.acme.com"), "acme.com");
        assert_eq!(registrable_domain("acme.com"), "acme.com");
        assert_eq!(registrable_domain("mail.acme.co.uk"), "acme.co.uk");
        assert_eq!(registrable_domain("acme.co.uk"), "acme.co.uk");
    }
}
