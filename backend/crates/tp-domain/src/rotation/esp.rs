//! ESP matching — pairing sender and recipient provider where it helps.
//!
//! research-deliverability.md §4.3. Detect the recipient's mailbox provider
//! from its MX records, and prefer to send from a mailbox on the same provider
//! family.
//!
//! # The honesty rule attached to this feature
//!
//! > *"`[CONVENTION]` This is standard practice on every major platform; there
//! > is no vendor documentation asserting a benefit, and we have measured none.
//! > Implement it, default it on, and describe it in the UI as a routing
//! > preference — not as a deliverability guarantee."*
//!
//! So: [`EspFamily`] is real, the matching is real, and any UI string built on
//! it says "routing preference". Never "improves deliverability".
//!
//! # And the degrade rule
//!
//! > *"The degrade branch is essential. A campaign that is 70% Microsoft
//! > recipients and has only Gmail mailboxes must still send."*
//!
//! [`prefer_matching`] returns the matched subset only when it can actually
//! carry the traffic; otherwise it hands back everything. A stall is worse than
//! a mismatch.

use core::fmt;

/// A mailbox-provider family, inferred from MX.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EspFamily {
    /// Gmail and Google Workspace.
    Google,
    /// Outlook.com, Exchange Online, Microsoft 365.
    Microsoft,
    /// Yahoo, AOL and the rest of the Yahoo estate.
    Yahoo,
    /// Zoho Mail.
    Zoho,
    /// Proofpoint — a security gateway in front of another provider.
    Proofpoint,
    /// Mimecast — likewise.
    Mimecast,
    /// Barracuda — likewise.
    Barracuda,
    /// Broadcom/Symantec Email Security (`messagelabs.com`).
    Symantec,
    /// Fastmail.
    Fastmail,
    /// Apple iCloud.
    Apple,
    /// Proton Mail.
    Proton,
    /// GMX / Web.de / 1&1.
    UnitedInternet,
    /// A provider we recognise as none of the above.
    Other(String),
    /// The domain has MX records we could not attribute.
    Unknown,
    /// **The domain has no MX at all.** Distinct from `Unknown` because it is
    /// also a bounce-risk signal (§6.2): mail to it will hard-bounce, and a
    /// domain publishing a null MX (RFC 7505) is saying so explicitly.
    NoMx,
}

impl EspFamily {
    /// A stable machine name for storage and for the API.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::Yahoo => "yahoo",
            Self::Zoho => "zoho",
            Self::Proofpoint => "proofpoint",
            Self::Mimecast => "mimecast",
            Self::Barracuda => "barracuda",
            Self::Symantec => "symantec",
            Self::Fastmail => "fastmail",
            Self::Apple => "apple",
            Self::Proton => "proton",
            Self::UnitedInternet => "united_internet",
            Self::Other(s) => s,
            Self::Unknown => "unknown",
            Self::NoMx => "no_mx",
        }
    }

    /// Whether this family is a security gateway sitting in front of a real
    /// mailbox provider rather than the provider itself.
    ///
    /// Matters because "match the ESP" is meaningless against a gateway: the
    /// mailbox behind Mimecast could be anything, and the gateway is what
    /// decides delivery. `[PRODUCT]` A gateway is treated as unmatched rather
    /// than being paired with itself.
    #[must_use]
    pub fn is_gateway(&self) -> bool {
        matches!(
            self,
            Self::Proofpoint | Self::Mimecast | Self::Barracuda | Self::Symantec
        )
    }

    /// Whether a send to this family can be ESP-matched at all.
    #[must_use]
    pub fn is_matchable(&self) -> bool {
        !matches!(self, Self::Unknown | Self::NoMx) && !self.is_gateway()
    }

    /// Whether this family is a signal that the address will bounce.
    #[must_use]
    pub fn is_bounce_risk(&self) -> bool {
        matches!(self, Self::NoMx)
    }
}

impl fmt::Display for EspFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Suffix → family table, longest-suffix-first within each family.
///
/// The suffixes are what §4.3 lists, extended with the ones that appear
/// constantly in practice. Matching is on the **MX hostname**, not the
/// recipient domain: `acme.com` tells you nothing, `aspmx.l.google.com` tells
/// you everything.
const MX_SUFFIXES: &[(&str, &str)] = &[
    ("google.com", "google"),
    ("googlemail.com", "google"),
    ("psmtp.com", "google"),
    ("protection.outlook.com", "microsoft"),
    ("mail.protection.outlook.com", "microsoft"),
    ("outlook.com", "microsoft"),
    ("microsoft.com", "microsoft"),
    ("office365.us", "microsoft"),
    ("hotmail.com", "microsoft"),
    ("yahoodns.net", "yahoo"),
    ("yahoo.com", "yahoo"),
    ("aol.com", "yahoo"),
    ("zoho.com", "zoho"),
    ("zoho.eu", "zoho"),
    ("zohomail.com", "zoho"),
    ("pphosted.com", "proofpoint"),
    ("ppe-hosted.com", "proofpoint"),
    ("proofpoint.com", "proofpoint"),
    ("mimecast.com", "mimecast"),
    ("mimecast.co.za", "mimecast"),
    ("barracudanetworks.com", "barracuda"),
    ("barracuda.com", "barracuda"),
    ("messagelabs.com", "symantec"),
    ("messagingengine.com", "fastmail"),
    ("fastmail.com", "fastmail"),
    ("icloud.com", "apple"),
    ("me.com", "apple"),
    ("apple.com", "apple"),
    ("protonmail.ch", "proton"),
    ("proton.me", "proton"),
    ("gmx.net", "united_internet"),
    ("kundenserver.de", "united_internet"),
    ("1und1.de", "united_internet"),
];

/// One MX record: preference and exchange hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// Lower is more preferred (RFC 5321 §5.1).
    pub preference: u16,
    /// The exchange host.
    pub exchange: String,
}

impl MxRecord {
    /// Build one.
    #[must_use]
    pub fn new(preference: u16, exchange: impl Into<String>) -> Self {
        Self {
            preference,
            exchange: exchange.into(),
        }
    }

    /// Whether this is RFC 7505's "null MX" — preference 0, empty exchange —
    /// which declares the domain accepts no mail at all.
    #[must_use]
    pub fn is_null_mx(&self) -> bool {
        let host = self.exchange.trim().trim_end_matches('.');
        self.preference == 0 && host.is_empty()
    }
}

/// Classify a recipient domain from its MX records.
///
/// research-deliverability.md §4.3's `esp_family`, with one correction: the
/// pseudocode looks only at `mx[0]`, and real estates publish a gateway at low
/// preference with the real provider behind it. We take the most-preferred
/// record that we recognise, so `10 mimecast, 20 aspmx.l.google.com` still
/// classifies as Mimecast (correct — the gateway is what we talk to) while
/// `10 unknown-host, 20 aspmx.l.google.com` classifies as Google rather than
/// giving up.
#[must_use]
pub fn classify_mx(records: &[MxRecord]) -> EspFamily {
    if records.is_empty() {
        return EspFamily::NoMx;
    }
    if records.iter().any(MxRecord::is_null_mx) {
        return EspFamily::NoMx;
    }

    let mut sorted: Vec<&MxRecord> = records.iter().collect();
    sorted.sort_by_key(|r| r.preference);

    for record in sorted {
        if let Some(family) = classify_host(&record.exchange) {
            return family;
        }
    }
    EspFamily::Unknown
}

/// Classify a single MX hostname.
#[must_use]
pub fn classify_host(host: &str) -> Option<EspFamily> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    // Longest suffix wins, so `mail.protection.outlook.com` is not shadowed by
    // a shorter entry that happens to appear earlier in the table.
    let best = MX_SUFFIXES
        .iter()
        .filter(|(suffix, _)| host == *suffix || host.ends_with(&format!(".{suffix}")))
        .max_by_key(|(suffix, _)| suffix.len())?;

    Some(match best.1 {
        "google" => EspFamily::Google,
        "microsoft" => EspFamily::Microsoft,
        "yahoo" => EspFamily::Yahoo,
        "zoho" => EspFamily::Zoho,
        "proofpoint" => EspFamily::Proofpoint,
        "mimecast" => EspFamily::Mimecast,
        "barracuda" => EspFamily::Barracuda,
        "symantec" => EspFamily::Symantec,
        "fastmail" => EspFamily::Fastmail,
        "apple" => EspFamily::Apple,
        "proton" => EspFamily::Proton,
        "united_internet" => EspFamily::UnitedInternet,
        other => EspFamily::Other(other.to_owned()),
    })
}

/// Minimum floor on the MX cache TTL, in seconds. `[PRODUCT]` §4.3.
///
/// > *"Cache MX lookups in Postgres with the RRset TTL (floor 3600s) — a
/// > campaign to 10,000 leads must not issue 10,000 MX queries per step."*
pub const MX_CACHE_TTL_FLOOR_SECS: u32 = 3600;

/// Ceiling on the MX cache TTL. `[PRODUCT]` A week: long enough to matter, short
/// enough that a migrated domain is noticed.
pub const MX_CACHE_TTL_CEILING_SECS: u32 = 7 * 24 * 3600;

/// Clamp a DNS TTL into the caching band.
#[must_use]
pub fn clamp_mx_ttl(record_ttl_secs: u32) -> u32 {
    record_ttl_secs.clamp(MX_CACHE_TTL_FLOOR_SECS, MX_CACHE_TTL_CEILING_SECS)
}

/// The share of the candidate pool's capacity that must be ESP-matched before
/// the matched subset is used. `[PRODUCT]` §4.3 `min_matched_credit`.
///
/// Expressed as a fraction of total available credit rather than an absolute
/// number, so it means the same thing for a two-mailbox workspace and a
/// two-hundred-mailbox one.
pub const MIN_MATCHED_CREDIT_SHARE: f64 = 0.20;

/// Narrow a candidate list to mailboxes matching the recipient's family, or
/// return the whole list when narrowing would stall the campaign.
///
/// `credit_of` supplies each candidate's available capacity — see
/// [`super::credit`]. The matched subset is used only when it holds at least
/// [`MIN_MATCHED_CREDIT_SHARE`] of the pool's total credit; otherwise every
/// candidate is returned and the send goes out unmatched.
///
/// Returns `(candidates, matched)` where `matched` says whether the narrowing
/// happened — the caller records it so §4.3's *"38% of your sends are
/// ESP-matched"* figure can be shown.
pub fn prefer_matching<'a, T, F>(
    candidates: &'a [T],
    recipient: &EspFamily,
    family_of: impl Fn(&T) -> &EspFamily,
    credit_of: F,
) -> (Vec<&'a T>, bool)
where
    F: Fn(&T) -> f64,
{
    let all: Vec<&T> = candidates.iter().collect();

    if !recipient.is_matchable() {
        return (all, false);
    }

    let total: f64 = candidates.iter().map(&credit_of).sum();
    if total <= 0.0 {
        return (all, false);
    }

    let matched: Vec<&T> = candidates
        .iter()
        .filter(|c| family_of(c) == recipient)
        .collect();

    let matched_credit: f64 = matched.iter().map(|c| credit_of(c)).sum();

    if matched.is_empty() || matched_credit / total < MIN_MATCHED_CREDIT_SHARE {
        // Degrade rather than stall.
        (all, false)
    } else {
        (matched, true)
    }
}

/// The ESP-match rate of a set of sends, for the per-campaign figure §4.3 asks
/// the UI to surface.
///
/// Returns `None` for zero sends rather than `0.0`: "no data" and "0% matched"
/// are different statements and the UI should not conflate them.
#[must_use]
pub fn match_rate(matched: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        #[allow(
            clippy::cast_precision_loss,
            reason = "mailbox counters cannot reach 2^53"
        )]
        Some((matched as f64) / (total as f64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mx(pref: u16, host: &str) -> MxRecord {
        MxRecord::new(pref, host)
    }

    #[test]
    fn google_workspace_is_recognised() {
        let records = vec![
            mx(1, "aspmx.l.google.com."),
            mx(5, "alt1.aspmx.l.google.com."),
            mx(10, "alt3.aspmx.l.google.com."),
        ];
        assert_eq!(classify_mx(&records), EspFamily::Google);
    }

    #[test]
    fn microsoft_365_is_recognised() {
        let records = vec![mx(0, "acme-com.mail.protection.outlook.com.")];
        assert_eq!(classify_mx(&records), EspFamily::Microsoft);
    }

    #[test]
    fn the_longest_suffix_wins() {
        // `mail.protection.outlook.com` and `outlook.com` both match; the
        // longer one must win so a future divergence in the table is honoured.
        assert_eq!(
            classify_host("acme.mail.protection.outlook.com"),
            Some(EspFamily::Microsoft)
        );
    }

    #[test]
    fn every_family_in_the_table_is_recognised() {
        let cases = [
            ("aspmx.l.google.com", EspFamily::Google),
            ("acme.mail.protection.outlook.com", EspFamily::Microsoft),
            ("mta5.am0.yahoodns.net", EspFamily::Yahoo),
            ("mx.zoho.eu", EspFamily::Zoho),
            ("mx0a-000001.pphosted.com", EspFamily::Proofpoint),
            ("uk-smtp-inbound-1.mimecast.com", EspFamily::Mimecast),
            ("mx.acme.com.barracudanetworks.com", EspFamily::Barracuda),
            ("cluster1.eu.messagelabs.com", EspFamily::Symantec),
            ("in1-smtp.messagingengine.com", EspFamily::Fastmail),
            ("mx01.mail.icloud.com", EspFamily::Apple),
            ("mail.protonmail.ch", EspFamily::Proton),
            ("mx00.kundenserver.de", EspFamily::UnitedInternet),
        ];
        for (host, expected) in cases {
            assert_eq!(classify_host(host), Some(expected), "{host}");
        }
    }

    #[test]
    fn a_trailing_root_dot_and_case_do_not_matter() {
        assert_eq!(
            classify_host("ASPMX.L.GOOGLE.COM."),
            Some(EspFamily::Google)
        );
    }

    #[test]
    fn a_suffix_must_be_on_a_label_boundary() {
        // `notgoogle.com` must not match `google.com`.
        assert_eq!(classify_host("mx.notgoogle.com"), None);
        // ...but the bare suffix itself does.
        assert_eq!(classify_host("google.com"), Some(EspFamily::Google));
    }

    #[test]
    fn no_mx_records_at_all_is_a_bounce_risk() {
        let family = classify_mx(&[]);
        assert_eq!(family, EspFamily::NoMx);
        assert!(family.is_bounce_risk());
        assert!(!family.is_matchable());
    }

    #[test]
    fn a_null_mx_is_a_bounce_risk() {
        // RFC 7505: `0 .` means "this domain accepts no mail".
        let family = classify_mx(&[mx(0, ".")]);
        assert_eq!(family, EspFamily::NoMx);
        assert!(family.is_bounce_risk());
    }

    #[test]
    fn an_unrecognised_provider_is_unknown_not_a_bounce_risk() {
        let family = classify_mx(&[mx(10, "mail.selfhosted.example")]);
        assert_eq!(family, EspFamily::Unknown);
        assert!(!family.is_bounce_risk());
        assert!(!family.is_matchable());
    }

    #[test]
    fn a_gateway_in_front_of_google_classifies_as_the_gateway() {
        // We talk to the gateway, and the gateway decides delivery.
        let records = vec![
            mx(10, "uk-smtp-inbound-1.mimecast.com"),
            mx(20, "aspmx.l.google.com"),
        ];
        let family = classify_mx(&records);
        assert_eq!(family, EspFamily::Mimecast);
        assert!(family.is_gateway());
        assert!(!family.is_matchable(), "matching a gateway is meaningless");
    }

    #[test]
    fn an_unrecognised_primary_falls_through_to_a_recognised_backup() {
        // The §4.3 pseudocode looks only at `mx[0]` and would give up here.
        let records = vec![
            mx(10, "mail.acme-internal.example"),
            mx(20, "alt1.aspmx.l.google.com"),
        ];
        assert_eq!(classify_mx(&records), EspFamily::Google);
    }

    #[test]
    fn preference_order_is_honoured_regardless_of_input_order() {
        let records = vec![
            mx(50, "aspmx.l.google.com"),
            mx(10, "acme.mail.protection.outlook.com"),
        ];
        assert_eq!(classify_mx(&records), EspFamily::Microsoft);
    }

    // ── prefer_matching ─────────────────────────────────────────────────────

    #[derive(Debug)]
    struct Mailbox {
        family: EspFamily,
        credit: f64,
    }

    fn pool() -> Vec<Mailbox> {
        vec![
            Mailbox {
                family: EspFamily::Google,
                credit: 10.0,
            },
            Mailbox {
                family: EspFamily::Google,
                credit: 10.0,
            },
            Mailbox {
                family: EspFamily::Microsoft,
                credit: 10.0,
            },
        ]
    }

    #[test]
    fn a_well_supplied_match_narrows_the_pool() {
        let p = pool();
        let (chosen, matched) =
            prefer_matching(&p, &EspFamily::Google, |m| &m.family, |m| m.credit);
        assert!(matched);
        assert_eq!(chosen.len(), 2);
        assert!(chosen.iter().all(|m| m.family == EspFamily::Google));
    }

    /// The rule §4.3 calls essential.
    #[test]
    fn a_campaign_with_no_matching_mailboxes_still_sends() {
        let p = pool();
        let (chosen, matched) = prefer_matching(&p, &EspFamily::Yahoo, |m| &m.family, |m| m.credit);
        assert!(!matched);
        assert_eq!(chosen.len(), 3, "must degrade, not stall");
    }

    #[test]
    fn a_match_with_too_little_capacity_degrades() {
        let p = vec![
            Mailbox {
                family: EspFamily::Google,
                credit: 100.0,
            },
            Mailbox {
                family: EspFamily::Microsoft,
                // 1 of 101 total credit is under the 20% share.
                credit: 1.0,
            },
        ];
        let (chosen, matched) =
            prefer_matching(&p, &EspFamily::Microsoft, |m| &m.family, |m| m.credit);
        assert!(!matched);
        assert_eq!(chosen.len(), 2);
    }

    #[test]
    fn an_unmatchable_recipient_never_narrows() {
        let p = pool();
        for recipient in [EspFamily::Unknown, EspFamily::NoMx, EspFamily::Mimecast] {
            let (chosen, matched) = prefer_matching(&p, &recipient, |m| &m.family, |m| m.credit);
            assert!(!matched, "{recipient} should not narrow");
            assert_eq!(chosen.len(), 3);
        }
    }

    #[test]
    fn an_exhausted_pool_does_not_divide_by_zero() {
        let p = vec![Mailbox {
            family: EspFamily::Google,
            credit: 0.0,
        }];
        let (chosen, matched) =
            prefer_matching(&p, &EspFamily::Google, |m| &m.family, |m| m.credit);
        assert!(!matched);
        assert_eq!(chosen.len(), 1);
    }

    #[test]
    fn an_empty_pool_yields_an_empty_result() {
        let p: Vec<Mailbox> = Vec::new();
        let (chosen, matched) =
            prefer_matching(&p, &EspFamily::Google, |m| &m.family, |m| m.credit);
        assert!(!matched);
        assert!(chosen.is_empty());
    }

    // ── caching and reporting ───────────────────────────────────────────────

    #[test]
    fn mx_ttl_is_clamped_into_the_caching_band() {
        assert_eq!(clamp_mx_ttl(60), MX_CACHE_TTL_FLOOR_SECS);
        assert_eq!(clamp_mx_ttl(7200), 7200);
        assert_eq!(clamp_mx_ttl(u32::MAX), MX_CACHE_TTL_CEILING_SECS);
        assert_eq!(MX_CACHE_TTL_FLOOR_SECS, 3600);
    }

    #[test]
    fn match_rate_distinguishes_no_data_from_zero_percent() {
        assert_eq!(match_rate(0, 0), None);
        assert_eq!(match_rate(0, 100), Some(0.0));
        assert_eq!(match_rate(38, 100), Some(0.38));
    }

    #[test]
    fn family_names_are_stable_and_distinct() {
        let all = [
            EspFamily::Google,
            EspFamily::Microsoft,
            EspFamily::Yahoo,
            EspFamily::Zoho,
            EspFamily::Proofpoint,
            EspFamily::Mimecast,
            EspFamily::Barracuda,
            EspFamily::Symantec,
            EspFamily::Fastmail,
            EspFamily::Apple,
            EspFamily::Proton,
            EspFamily::UnitedInternet,
            EspFamily::Unknown,
            EspFamily::NoMx,
        ];
        let mut names: Vec<&str> = all.iter().map(EspFamily::as_str).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len());
    }
}
