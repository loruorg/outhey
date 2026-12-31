//! The finding-code catalogue: one enum, stable codes, human text and the fix.
//!
//! Every DNS-shaped verdict this product renders is one of these. The UI never
//! invents prose for a failing check — it renders [`FindingCode::title`],
//! [`FindingCode::meaning`] and [`FindingCode::fix`] verbatim, which is why
//! those strings live in the domain crate next to the code that produces them
//! rather than in a template the parser cannot see.
//!
//! # The codes are shared with the schema
//!
//! `backend/migrations/0081_dns_checks.sql` seeds a `dns_finding_code` table
//! with exactly these codes, severities, titles, meanings and fixes, and
//! `dns_check_finding.code` is a foreign key into it. The schema is
//! authoritative — it is what an operator's per-workspace severity override
//! points at — and this enum is its compile-time mirror, so a typo in a code
//! string is a build failure here rather than a foreign-key violation at
//! 3 a.m. [`tests::catalogue_matches_the_migration`] reads the migration and
//! asserts the two sets are identical in both directions.
//!
//! # Severity is a default, not a verdict
//!
//! [`FindingCode::default_severity`] is what ships. A workspace may override it
//! (`workspace_dns_finding_policy.severity_override`) or mute the finding with
//! a recorded reason. Code that renders a finding therefore carries the
//! severity in force — see [`Finding`] — rather than reading the default back
//! off the code.

use core::fmt;

/// How much a finding matters.
///
/// Ordered, so the maximum over a set of findings is the overall verdict.
/// `Pass` is a real finding rather than the absence of one: "SPF passes, and
/// here is the record we saw" is what an operator wants after a fix, and a
/// check that renders nothing on success is a check nobody trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// The check succeeded.
    Pass,
    /// Worth knowing; nothing is wrong.
    Info,
    /// Working now, but fragile or about to break.
    Warn,
    /// Broken. Mail is being harmed, or will be.
    Fail,
}

impl Severity {
    /// The stable machine name, matching the schema's `check` constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    /// Parse from the schema's spelling.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "pass" => Some(Self::Pass),
            "info" => Some(Self::Info),
            "warn" => Some(Self::Warn),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }

    /// The worse of two severities.
    #[must_use]
    pub fn worse(self, other: Self) -> Self {
        if other > self { other } else { self }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which record family a finding belongs to.
///
/// Matches `dns_finding_code.namespace`. Note `mtasts` and `tlsrpt` carry no
/// separator inside them: that is the schema's spelling, and the code regex
/// (`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`) permits exactly one dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Namespace {
    /// RFC 7208.
    Spf,
    /// RFC 6376.
    Dkim,
    /// RFC 9989 (formerly RFC 7489).
    Dmarc,
    /// Mail exchangers, RFC 5321 / RFC 7505.
    Mx,
    /// Reverse DNS.
    Ptr,
    /// RFC 8461.
    MtaSts,
    /// RFC 8460.
    TlsRpt,
    /// Brand indicators; still an Internet-Draft.
    Bimi,
    /// End-to-end alignment, provable only from a live message.
    Align,
    /// The workspace's tracking host.
    Tracking,
    /// Blocklist listings.
    Blocklist,
    /// DNSSEC validation state.
    Dnssec,
    /// Delegation and data-entry faults that belong to no single record.
    Ns,
}

impl Namespace {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spf => "spf",
            Self::Dkim => "dkim",
            Self::Dmarc => "dmarc",
            Self::Mx => "mx",
            Self::Ptr => "ptr",
            Self::MtaSts => "mtasts",
            Self::TlsRpt => "tlsrpt",
            Self::Bimi => "bimi",
            Self::Align => "align",
            Self::Tracking => "tracking",
            Self::Blocklist => "blocklist",
            Self::Dnssec => "dnssec",
            Self::Ns => "ns",
        }
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Generates the code enum and its metadata from one list, so a code, its
/// severity and its prose cannot drift apart across separate `match` arms.
macro_rules! finding_catalogue {
    (
        $(
            $variant:ident => {
                code: $code:literal,
                namespace: $ns:expr,
                severity: $severity:expr,
                blocks_readiness: $blocks:literal,
                advisory: $advisory:literal,
                title: $title:literal,
                meaning: $meaning:literal,
                fix: $fix:expr,
            }
        ),* $(,)?
    ) => {
        /// One machine-readable finding about one record.
        ///
        /// Stable: a code that has shipped is never renamed or repurposed, and
        /// an operator's mute rule keys on it. New codes are appended.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum FindingCode {
            $(
                #[doc = $title]
                #[doc = ""]
                #[doc = $meaning]
                $variant,
            )*
        }

        impl FindingCode {
            /// Every code in the catalogue, in catalogue order.
            pub const ALL: &'static [FindingCode] = &[ $( FindingCode::$variant ),* ];

            /// The stable dotted code, e.g. `spf.lookup_limit_exceeded`.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self { $( Self::$variant => $code, )* }
            }

            /// The record family this belongs to.
            #[must_use]
            pub const fn namespace(self) -> Namespace {
                match self { $( Self::$variant => $ns, )* }
            }

            /// The severity that ships, before any workspace override.
            #[must_use]
            pub const fn default_severity(self) -> Severity {
                match self { $( Self::$variant => $severity, )* }
            }

            /// Whether a mailbox on this domain is held out of campaign
            /// sending while this finding stands at its default severity.
            #[must_use]
            pub const fn blocks_readiness(self) -> bool {
                match self { $( Self::$variant => $blocks, )* }
            }

            /// Whether the evidence is a heuristic, so the finding states a
            /// question rather than a verdict.
            #[must_use]
            pub const fn advisory_by_default(self) -> bool {
                match self { $( Self::$variant => $advisory, )* }
            }

            /// One-line headline, rendered verbatim.
            #[must_use]
            pub const fn title(self) -> &'static str {
                match self { $( Self::$variant => $title, )* }
            }

            /// One sentence saying what is true and why it matters. Verbatim.
            #[must_use]
            pub const fn meaning(self) -> &'static str {
                match self { $( Self::$variant => $meaning, )* }
            }

            /// What to do about it. `None` for codes that need no action.
            #[must_use]
            pub const fn fix(self) -> Option<&'static str> {
                match self { $( Self::$variant => $fix, )* }
            }

            /// Look a code up by its dotted string, e.g. from a stored row.
            #[must_use]
            pub fn parse(code: &str) -> Option<Self> {
                match code {
                    $( $code => Some(Self::$variant), )*
                    _ => None,
                }
            }
        }
    };
}

finding_catalogue! {
    // ── SPF, RFC 7208 ───────────────────────────────────────────────────────
    SpfPass => {
        code: "spf.pass", namespace: Namespace::Spf, severity: Severity::Pass,
        blocks_readiness: false, advisory: false,
        title: "SPF passes",
        meaning: "A single valid SPF record was found and it is within the DNS-term budget.",
        fix: None,
    },
    SpfMissing => {
        code: "spf.missing", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "No SPF record",
        meaning: "This domain publishes no SPF record, so receivers have nothing to check the sending IP against.",
        fix: Some("Publish a TXT record at the domain apex beginning \"v=spf1\"."),
    },
    SpfMultipleRecords => {
        code: "spf.multiple_records", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Two SPF records",
        meaning: "More than one v=spf1 TXT record exists at this name; RFC 7208 makes SPF permerror in that case, so SPF fails entirely.",
        fix: Some("Merge the records into one TXT value. Never add a second \"v=spf1\" record."),
    },
    SpfLookupLimitExceeded => {
        code: "spf.lookup_limit_exceeded", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "SPF over the 10-lookup limit",
        meaning: "The record needs more than 10 DNS-term lookups to evaluate, which is a permerror at every receiver.",
        fix: Some("Remove or flatten the costliest include. RFC 7208 §4.6.4 allows 10 DNS-term lookups."),
    },
    SpfLookupLimitNear => {
        code: "spf.lookup_limit_near", namespace: Namespace::Spf, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "SPF near the lookup limit",
        meaning: "8 or 9 of the 10 permitted DNS-term lookups are used; one more include will break SPF.",
        fix: Some("Flatten or remove an include before adding another sender."),
    },
    SpfVoidLimitExceeded => {
        code: "spf.void_limit_exceeded", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Too many void SPF lookups",
        meaning: "More than two SPF lookups returned NXDOMAIN or an empty answer, which is a permerror.",
        fix: Some("Remove includes that point at names which no longer exist."),
    },
    SpfPermerror => {
        code: "spf.permerror", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "SPF permerror",
        meaning: "The record could not be parsed. Receivers treat this as no SPF at all.",
        fix: Some("Correct the record syntax."),
    },
    SpfPlusAll => {
        code: "spf.plus_all", namespace: Namespace::Spf, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "SPF ends with +all",
        meaning: "The record authorises every host on the internet to send as this domain.",
        fix: Some("Change the final mechanism to ~all or -all."),
    },
    SpfPtrMechanism => {
        code: "spf.ptr_mechanism", namespace: Namespace::Spf, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "SPF uses the ptr mechanism",
        meaning: "RFC 7208 deprecates ptr; several receivers ignore or penalise it.",
        fix: Some("Replace ptr with ip4/ip6/include mechanisms."),
    },
    SpfRecordTooLong => {
        code: "spf.record_too_long", namespace: Namespace::Spf, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "SPF value exceeds 255 octets",
        meaning: "The TXT value must be split into multiple quoted strings; some DNS hosts do this silently and some do not.",
        fix: Some("Split the value into 255-octet quoted strings, or shorten it."),
    },
    SpfMergeWouldReplace => {
        code: "spf.merge_would_replace", namespace: Namespace::Spf, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "Applying this record would replace an existing SPF",
        meaning: "A different SPF record already exists here; writing ours would drop the sender it authorises.",
        fix: Some("Merge the two records. Review the diff before applying."),
    },

    // ── DKIM, RFC 6376 ──────────────────────────────────────────────────────
    DkimPass => {
        code: "dkim.pass", namespace: Namespace::Dkim, severity: Severity::Pass,
        blocks_readiness: false, advisory: false,
        title: "DKIM key published",
        meaning: "The selector resolves to a parseable public key.",
        fix: None,
    },
    DkimNoSelectorConfigured => {
        code: "dkim.no_selector_configured", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "No DKIM selector configured",
        meaning: "Nothing in this workspace knows which selector this domain signs with, so DKIM cannot be checked.",
        fix: Some("Generate a key, or record the selector your provider signs with."),
    },
    DkimSelectorNotPublished => {
        code: "dkim.selector_not_published", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "DKIM selector not published",
        meaning: "The configured selector has no TXT record, so every signature this domain makes will fail verification.",
        fix: Some("Publish the generated TXT record at the selector host."),
    },
    DkimKeyTruncated => {
        code: "dkim.key_truncated", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "DKIM key does not parse as a public key",
        meaning: "The published p= value is not a valid SPKI DER structure. This is almost always a truncated long TXT value.",
        fix: Some("Republish the key. Your DNS provider may require the value split into 255-octet quoted strings."),
    },
    DkimKeyTooSmall => {
        code: "dkim.key_too_small", namespace: Namespace::Dkim, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DKIM key under 2048 bits",
        meaning: "A 1024-bit key is accepted today but is below current guidance.",
        fix: Some("Generate a 2048-bit key and rotate to it."),
    },
    DkimRevokedEmptyP => {
        code: "dkim.revoked_empty_p", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "DKIM key revoked (empty p=)",
        meaning: "The published record has an empty p= tag, which means the key is revoked; signatures with this selector will fail.",
        fix: Some("Publish the current public key, or rotate to a new selector."),
    },
    DkimTestingMode => {
        code: "dkim.testing_mode", namespace: Namespace::Dkim, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DKIM in testing mode (t=y)",
        meaning: "Receivers are told to treat this domain as testing and may ignore signature failures.",
        fix: Some("Remove the t=y tag once signing is verified."),
    },
    DkimGoogleDefaultSelector => {
        code: "dkim.google_default_selector", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Signing with the Google default selector",
        meaning: "Mail is signed as *.gappssmtp.com, which can never be DMARC-aligned with your From: domain.",
        fix: Some("Enable DKIM for this domain in Google Admin then republish the selector."),
    },
    DkimSha1Permitted => {
        code: "dkim.sha1_permitted", namespace: Namespace::Dkim, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DKIM record permits SHA-1",
        meaning: "The h= tag allows sha1, which several receivers no longer accept.",
        fix: Some("Restrict the record to h=sha256."),
    },
    DkimPublishedNotSigning => {
        code: "dkim.published_not_signing", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "DKIM published but not signing",
        meaning: "A key is published and looks correct, but observed Authentication-Results show no DKIM signature from this domain.",
        fix: Some("Enable DKIM signing in the tenant. A published CNAME with signing disabled looks correct and signs nothing."),
    },
    DkimCnameNotResolving => {
        code: "dkim.cname_not_resolving", namespace: Namespace::Dkim, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Provider DKIM CNAME does not resolve",
        meaning: "The two CNAMEs a Microsoft 365 tenant requires are absent or point elsewhere.",
        fix: Some("Publish both CNAMEs exactly as generated from the tenant token."),
    },

    // ── DMARC, RFC 9989 ─────────────────────────────────────────────────────
    DmarcPass => {
        code: "dmarc.pass", namespace: Namespace::Dmarc, severity: Severity::Pass,
        blocks_readiness: false, advisory: false,
        title: "DMARC published",
        meaning: "A valid DMARC record was found for the organizational domain.",
        fix: None,
    },
    DmarcMissing => {
        code: "dmarc.missing", namespace: Namespace::Dmarc, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "No DMARC record",
        meaning: "This domain publishes no DMARC policy, which bulk-sender requirements now require.",
        fix: Some("Publish _dmarc TXT with at least v=DMARC1; p=none; rua=mailto:..."),
    },
    DmarcParseError => {
        code: "dmarc.parse_error", namespace: Namespace::Dmarc, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "DMARC record does not parse",
        meaning: "The record exists but is malformed, so receivers ignore it entirely.",
        fix: Some("Correct the record syntax."),
    },
    DmarcPolicyNone => {
        code: "dmarc.policy_none", namespace: Namespace::Dmarc, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DMARC policy is p=none",
        meaning: "Nothing is enforced. p=none is the correct starting point but not a destination.",
        fix: Some("Advance the policy ladder once aggregate reports show all your legitimate sources aligned."),
    },
    DmarcNoRua => {
        code: "dmarc.no_rua", namespace: Namespace::Dmarc, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DMARC has no rua address",
        meaning: "Without an aggregate report address you cannot see who is sending as your domain, and the policy ladder has no evidence to advance on.",
        fix: Some("Add rua=mailto: pointing at your report ingest address."),
    },
    DmarcExternalRuaUnauthorized => {
        code: "dmarc.external_rua_unauthorized", namespace: Namespace::Dmarc, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "External rua destination not authorised",
        meaning: "The rua address is on another domain and that domain publishes no _report._dmarc authorisation, so reports are not sent.",
        fix: Some("Publish the generated _report._dmarc record on the destination domain."),
    },
    DmarcPctTagRemovedIn9989 => {
        code: "dmarc.pct_tag_removed_in_9989", namespace: Namespace::Dmarc, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DMARC uses the removed pct tag",
        meaning: "RFC 9989 removed pct=. Receivers implementing 9989 ignore it, so the rollout is not partial in the way it appears.",
        fix: Some("Remove pct= and use the quarantine stages of the policy ladder instead."),
    },
    DmarcNoNpTag => {
        code: "dmarc.no_np_tag", namespace: Namespace::Dmarc, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "No np= policy for non-existent subdomains",
        meaning: "Subdomains that do not exist have no explicit policy.",
        fix: Some("Add np=reject once the main policy is settled."),
    },
    DmarcTreeWalkInherited => {
        code: "dmarc.tree_walk_inherited", namespace: Namespace::Dmarc, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "Policy inherited from the organizational domain",
        meaning: "No record at this exact name; the RFC 9989 tree walk found the policy at the organizational domain.",
        fix: None,
    },

    // ── MX ──────────────────────────────────────────────────────────────────
    MxMissing => {
        code: "mx.missing", namespace: Namespace::Mx, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "No MX record",
        meaning: "The domain cannot receive mail, so bounces and replies are lost.",
        fix: Some("Publish MX records for this domain."),
    },
    MxNullMx => {
        code: "mx.null_mx", namespace: Namespace::Mx, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "Null MX (RFC 7505)",
        meaning: "This domain explicitly declares that it receives no mail.",
        fix: None,
    },
    MxPointsElsewhere => {
        code: "mx.points_elsewhere", namespace: Namespace::Mx, severity: Severity::Info,
        blocks_readiness: false, advisory: true,
        title: "MX does not match the configured provider",
        meaning: "The live MX does not match the provider preset selected for this domain. That may be deliberate.",
        fix: Some("Confirm which provider actually handles this domain's mail."),
    },

    // ── PTR ─────────────────────────────────────────────────────────────────
    PtrMissing => {
        code: "ptr.missing", namespace: Namespace::Ptr, severity: Severity::Warn,
        blocks_readiness: false, advisory: true,
        title: "No reverse DNS for the sending IP",
        meaning: "The egress IP has no PTR record. Informational on Google/Microsoft egress, actionable on your own MTA.",
        fix: Some("Ask the host of the sending IP to set a PTR matching your HELO name."),
    },
    PtrNoFcrdns => {
        code: "ptr.no_fcrdns", namespace: Namespace::Ptr, severity: Severity::Warn,
        blocks_readiness: false, advisory: true,
        title: "Reverse DNS is not forward-confirmed",
        meaning: "The PTR name does not resolve back to the sending IP.",
        fix: Some("Set matching forward and reverse records."),
    },

    // ── MTA-STS, RFC 8461 ───────────────────────────────────────────────────
    MtaStsTxtWithoutPolicy => {
        code: "mtasts.txt_without_policy", namespace: Namespace::MtaSts, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "MTA-STS TXT exists but the policy file does not",
        meaning: "Senders are told a policy exists and then cannot fetch it.",
        fix: Some("Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt or remove the TXT record."),
    },
    MtaStsPolicyMissingLiveMx => {
        code: "mtasts.policy_missing_live_mx", namespace: Namespace::MtaSts, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "MTA-STS enforce policy omits a live MX",
        meaning: "The policy is mode=enforce and does not list a host that currently receives your mail, so compliant senders will reject it. This one silently loses inbound mail.",
        fix: Some("Add the missing MX host to the policy, or set mode=testing until the list is right."),
    },
    MtaStsCertInvalid => {
        code: "mtasts.cert_invalid", namespace: Namespace::MtaSts, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "MTA-STS policy host certificate invalid",
        meaning: "The policy host does not present a valid certificate, so the policy cannot be trusted or fetched.",
        fix: Some("Fix the certificate on the mta-sts host."),
    },

    // ── TLS-RPT, RFC 8460 ───────────────────────────────────────────────────
    TlsRptMissing => {
        code: "tlsrpt.missing", namespace: Namespace::TlsRpt, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "No TLS-RPT record",
        meaning: "Nothing reports TLS negotiation failures for your inbound mail.",
        fix: Some("Publish _smtp._tls TXT with rua=mailto: pointing at your report ingest address."),
    },

    // ── BIMI (draft; informational only, never a gate) ───────────────────────
    BimiMissing => {
        code: "bimi.missing", namespace: Namespace::Bimi, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "No BIMI record",
        meaning: "No brand indicator is published. BIMI requires DMARC at quarantine or reject first.",
        fix: None,
    },
    BimiRequiresEnforcement => {
        code: "bimi.requires_enforcement", namespace: Namespace::Bimi, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "BIMI published below DMARC enforcement",
        meaning: "BIMI is published but DMARC is p=none, so no receiver will display the indicator.",
        fix: Some("Advance DMARC to quarantine or reject."),
    },
    BimiVmcMissing => {
        code: "bimi.vmc_missing", namespace: Namespace::Bimi, severity: Severity::Info,
        blocks_readiness: false, advisory: false,
        title: "BIMI without a VMC",
        meaning: "Gmail requires a Verified Mark Certificate to display the indicator.",
        fix: None,
    },

    // ── Alignment: only a live message can answer these ──────────────────────
    AlignNoPassingPath => {
        code: "align.no_passing_path", namespace: Namespace::Align, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Nothing passes aligned",
        meaning: "A live test message from this mailbox produced neither an aligned SPF pass nor an aligned DKIM pass. DNS inspection alone cannot detect this.",
        fix: Some("Fix SPF alignment (return-path domain) or DKIM alignment (signing d= must match the From: domain)."),
    },
    AlignSpfOnly => {
        code: "align.spf_only", namespace: Namespace::Align, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "Only SPF is aligned",
        meaning: "DMARC currently survives on SPF alone; forwarding will break it.",
        fix: Some("Get DKIM signing and aligned so forwarded mail still passes."),
    },

    // ── Tracking host ───────────────────────────────────────────────────────
    TrackingCnameMissing => {
        code: "tracking.cname_missing", namespace: Namespace::Tracking, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "Tracking CNAME not published",
        meaning: "Open pixels and link rewrites on this host will not resolve.",
        fix: Some("Publish the generated CNAME."),
    },
    TrackingCnameProxied => {
        code: "tracking.cname_proxied", namespace: Namespace::Tracking, severity: Severity::Warn,
        blocks_readiness: false, advisory: true,
        title: "Tracking CNAME appears to be proxied",
        meaning: "The answer looks like a CDN or reverse proxy rather than this instance, which breaks HTTP-01 issuance and can rewrite links.",
        fix: Some("Set the record to DNS-only rather than proxied."),
    },
    TrackingCertInvalid => {
        code: "tracking.cert_invalid", namespace: Namespace::Tracking, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "Tracking host certificate invalid",
        meaning: "Recipients clicking a tracked link will see a browser warning. A broken-TLS tracking link is worse than no tracking.",
        fix: Some("Reissue or fix the certificate before enabling tracking."),
    },
    TrackingNotSubdomainOfSender => {
        code: "tracking.not_subdomain_of_sender", namespace: Namespace::Tracking, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "Tracking host is not a subdomain of a sending domain",
        meaning: "An unrelated tracking hostname is a phishing pattern and defeats the reputation model.",
        fix: Some("Use a subdomain of a domain you send from."),
    },

    // ── Delegation and data-entry faults ────────────────────────────────────
    NsDelegationMismatch => {
        code: "ns.delegation_mismatch", namespace: Namespace::Ns, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "Parent NS does not match the configured DNS host",
        meaning: "Records written at the configured DNS host are not the ones the internet reads.",
        fix: Some("Point the registrar's nameservers at the DNS host you are editing, or edit the zone that is actually delegated."),
    },
    NsDoubledName => {
        code: "ns.doubled_name", namespace: Namespace::Ns, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "Record found at <name>.<domain>.<domain>",
        meaning: "The record was entered with a fully-qualified host in a field that already appends the domain.",
        fix: Some("Re-enter the host without the domain suffix, or with the trailing dot your provider expects."),
    },
    NsLiteralQuotesStored => {
        code: "ns.literal_quotes_stored", namespace: Namespace::Ns, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "Record value contains literal quote characters",
        meaning: "The DNS host stored the surrounding quotes as part of the value.",
        fix: Some("Re-enter the value without quotes."),
    },
    NsValueDiffers => {
        code: "ns.value_differs", namespace: Namespace::Ns, severity: Severity::Fail,
        blocks_readiness: false, advisory: false,
        title: "Published value differs from the generated value",
        meaning: "The record exists but does not match what we generated.",
        fix: Some("Compare character by character; invisible characters are revealed in the diff."),
    },

    // ── DNSSEC ──────────────────────────────────────────────────────────────
    DnssecBogus => {
        code: "dnssec.bogus", namespace: Namespace::Dnssec, severity: Severity::Warn,
        blocks_readiness: false, advisory: false,
        title: "DNSSEC validation failed",
        meaning: "A validating resolver returned SERVFAIL for this name, so some receivers cannot resolve it at all.",
        fix: Some("Check the DS record at the registrar against the zone's DNSKEY."),
    },

    // ── Blocklists ──────────────────────────────────────────────────────────
    BlocklistListed => {
        code: "blocklist.listed", namespace: Namespace::Blocklist, severity: Severity::Fail,
        blocks_readiness: true, advisory: false,
        title: "Listed on a blocklist",
        meaning: "The sending IP or domain appears on a monitored blocklist.",
        fix: Some("Follow the delisting process named on the listing."),
    },
    BlocklistClear => {
        code: "blocklist.clear", namespace: Namespace::Blocklist, severity: Severity::Pass,
        blocks_readiness: false, advisory: false,
        title: "Not listed",
        meaning: "No monitored blocklist returned a listing for this target.",
        fix: None,
    },
}

impl fmt::Display for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// The maximum length of one DNS character-string. RFC 1035 §3.3.14. `[RFC]`
///
/// A TXT RR may hold several of them and a resolver concatenates them with no
/// separator; a checker that reads only the first mis-reports every 2048-bit
/// DKIM key on the internet.
pub const TXT_CHARACTER_STRING_LIMIT: usize = 255;

/// A copy-pasteable DNS record, produced alongside any finding that has one.
///
/// `research-deliverability.md` §1.10.3: remediation must render to the exact
/// record an operator pastes into their DNS provider. A remediation that says
/// "add an SPF record" and leaves the operator to work out the value is why
/// domain setup takes an afternoon everywhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remediation {
    /// The fully-qualified name to create, e.g. `tp202608._domainkey.example.com`.
    pub record_name: String,
    /// `TXT`, `CNAME`, `MX`.
    pub record_type: &'static str,
    /// The value, exactly as it should be stored.
    pub record_value: String,
    /// Why this record is needed, in one sentence.
    pub why: String,
    /// Provider-specific warnings, e.g. the 255-octet split.
    pub notes: Vec<String>,
}

impl Remediation {
    /// A TXT remediation, the common case.
    #[must_use]
    pub fn txt(name: impl Into<String>, value: impl Into<String>, why: impl Into<String>) -> Self {
        let value: String = value.into();
        let notes = if value.len() > TXT_CHARACTER_STRING_LIMIT {
            vec![format!(
                "Value is {} octets; DNS character-strings are limited to {TXT_CHARACTER_STRING_LIMIT} \
                 octets each (RFC 1035 §3.3.14). Your DNS provider may require it split into \
                 multiple quoted strings.",
                value.len()
            )]
        } else {
            Vec::new()
        };
        Self {
            record_name: name.into(),
            record_type: "TXT",
            record_value: value,
            why: why.into(),
            notes,
        }
    }
}

/// One finding about one record, ready to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Which finding this is.
    pub code: FindingCode,
    /// The severity in force — the default, or the workspace's override.
    pub severity: Severity,
    /// The specifics: which include blew the budget, which MX is missing from
    /// the policy. `None` when the code's `meaning` says everything.
    pub detail: Option<String>,
    /// Verbatim evidence: the record as found, the count, the name queried.
    pub evidence: Vec<String>,
    /// The record to publish, when one applies.
    pub remediation: Option<Remediation>,
}

impl Finding {
    /// A finding at its default severity with no extra detail.
    #[must_use]
    pub fn new(code: FindingCode) -> Self {
        Self {
            code,
            severity: code.default_severity(),
            detail: None,
            evidence: Vec::new(),
            remediation: None,
        }
    }

    /// A finding at its default severity, with detail.
    #[must_use]
    pub fn detailed(code: FindingCode, detail: impl Into<String>) -> Self {
        Self {
            detail: Some(detail.into()),
            ..Self::new(code)
        }
    }

    /// Attach verbatim evidence.
    #[must_use]
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    /// Attach the record to publish.
    #[must_use]
    pub fn with_remediation(mut self, remediation: Remediation) -> Self {
        self.remediation = Some(remediation);
        self
    }

    /// Override the severity, as a workspace policy does.
    #[must_use]
    pub fn at_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Does this finding, at its current severity, hold a mailbox out of
    /// campaign sending?
    ///
    /// Both halves matter. A gating code downgraded to `warn` by a workspace
    /// policy no longer blocks, and a non-gating code does not start blocking
    /// because somebody raised its severity to `fail`.
    #[must_use]
    pub fn blocks_readiness(&self) -> bool {
        self.code.blocks_readiness() && self.severity == Severity::Fail
    }
}

/// The overall severity of a set of findings: the worst one present.
///
/// `Pass` for an empty set is deliberate — a check that produced no findings
/// found nothing wrong.
#[must_use]
pub fn overall_severity(findings: &[Finding]) -> Severity {
    findings
        .iter()
        .map(|finding| finding.severity)
        .fold(Severity::Pass, Severity::worse)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn codes_are_unique_and_well_formed() {
        let mut seen = BTreeSet::new();
        for code in FindingCode::ALL {
            assert!(seen.insert(code.code()), "duplicate code {}", code.code());

            let (namespace, local) = code
                .code()
                .split_once('.')
                .expect("every code is namespace.local");
            assert_eq!(
                namespace,
                code.namespace().as_str(),
                "{} declares namespace {}",
                code.code(),
                code.namespace()
            );
            assert!(!local.is_empty());
            assert!(
                local
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{} is not snake_case",
                code.code()
            );
            assert_eq!(
                code.code().matches('.').count(),
                1,
                "{} must contain exactly one dot (schema regex)",
                code.code()
            );
        }
    }

    #[test]
    fn every_code_round_trips_through_parse() {
        for code in FindingCode::ALL {
            assert_eq!(FindingCode::parse(code.code()), Some(*code));
        }
        assert_eq!(FindingCode::parse("spf.no_such_code"), None);
    }

    #[test]
    fn failing_codes_carry_a_fix() {
        for code in FindingCode::ALL {
            if code.default_severity() >= Severity::Warn {
                assert!(
                    code.fix().is_some(),
                    "{} is warn-or-worse and must tell the operator what to do",
                    code.code()
                );
            }
        }
    }

    #[test]
    fn only_failures_block_readiness() {
        for code in FindingCode::ALL {
            if code.blocks_readiness() {
                assert_eq!(
                    code.default_severity(),
                    Severity::Fail,
                    "{} blocks readiness but does not default to fail",
                    code.code()
                );
            }
        }
    }

    #[test]
    fn severity_override_controls_blocking() {
        assert!(Finding::new(FindingCode::SpfMissing).blocks_readiness());
        assert!(
            !Finding::new(FindingCode::SpfMissing)
                .at_severity(Severity::Warn)
                .blocks_readiness()
        );
        assert!(
            !Finding::new(FindingCode::DmarcNoRua)
                .at_severity(Severity::Fail)
                .blocks_readiness(),
            "raising a non-gating code's severity must not turn it into a gate"
        );
    }

    #[test]
    fn overall_severity_is_the_worst_present() {
        assert_eq!(overall_severity(&[]), Severity::Pass);
        assert_eq!(
            overall_severity(&[
                Finding::new(FindingCode::SpfPass),
                Finding::new(FindingCode::DmarcNoRua),
                Finding::new(FindingCode::DmarcNoNpTag),
            ]),
            Severity::Warn
        );
        assert_eq!(
            overall_severity(&[
                Finding::new(FindingCode::DmarcNoRua),
                Finding::new(FindingCode::SpfMissing),
            ]),
            Severity::Fail
        );
    }

    #[test]
    fn long_txt_remediation_warns_about_the_split() {
        assert!(
            Remediation::txt("example.com", "v=spf1 -all", "because")
                .notes
                .is_empty()
        );

        let long = Remediation::txt(
            "tp202608._domainkey.example.com",
            format!("v=DKIM1; k=rsa; p={}", "A".repeat(400)),
            "because",
        );
        assert_eq!(long.notes.len(), 1);
        assert!(long.notes.iter().any(|note| note.contains("255")));
    }

    /// The migration is ground truth for the catalogue. If somebody adds a code
    /// on one side only, the two disagree the moment a finding is stored, and
    /// the failure is a foreign-key violation in production rather than here.
    ///
    /// Skips (rather than fails) when the migration is not on disk, so the
    /// crate stays testable when vendored on its own.
    #[test]
    fn catalogue_matches_the_migration() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../migrations/0081_dns_checks.sql"
        );
        let Ok(sql) = std::fs::read_to_string(path) else {
            // Vendored without the migrations: nothing to compare against.
            return;
        };

        // Every seeded row starts a line with `('<code>','<namespace>','<severity>',…`.
        let mut in_seed = false;
        let mut from_sql: BTreeSet<(String, String, String)> = BTreeSet::new();
        for line in sql.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("insert into dns_finding_code") {
                in_seed = true;
                continue;
            }
            if in_seed && trimmed.starts_with("create ") {
                in_seed = false;
            }
            if !in_seed || !trimmed.starts_with("('") {
                continue;
            }
            let fields: Vec<&str> = trimmed.trim_start_matches('(').split("','").collect();
            let (Some(code), Some(namespace), Some(severity)) =
                (fields.first(), fields.get(1), fields.get(2))
            else {
                continue;
            };
            from_sql.insert((
                code.trim_start_matches('\'').to_owned(),
                (*namespace).to_owned(),
                (*severity).to_owned(),
            ));
        }

        assert!(
            from_sql.len() > 40,
            "parsed only {} rows from the migration; the parser is wrong, not the catalogue",
            from_sql.len()
        );

        let from_rust: BTreeSet<(String, String, String)> = FindingCode::ALL
            .iter()
            .map(|code| {
                (
                    code.code().to_owned(),
                    code.namespace().as_str().to_owned(),
                    code.default_severity().as_str().to_owned(),
                )
            })
            .collect();

        let missing_in_rust: Vec<_> = from_sql.difference(&from_rust).collect();
        let missing_in_sql: Vec<_> = from_rust.difference(&from_sql).collect();
        assert!(
            missing_in_rust.is_empty() && missing_in_sql.is_empty(),
            "finding catalogue drift.\nin the migration but not in FindingCode: {missing_in_rust:#?}\n\
             in FindingCode but not in the migration: {missing_in_sql:#?}"
        );
    }
}
