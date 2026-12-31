//! Provider taxonomy: who signs, what the ceiling is, and what we default to.
//!
//! # Two different numbers, and confusing them burns domains
//!
//! A **provider ceiling** is an anti-abuse limit published by Google or
//! Microsoft `[VENDOR]`. Exceeding it gets the mailbox suspended.
//!
//! A **default cap** is what this product ships `[PRODUCT]`, and it is an order
//! of magnitude lower. That gap is deliberate: cold volume anywhere near the
//! ceiling from a single mailbox is a reputation event whether or not the
//! provider accepts the mail. The UI shows both, always, so the operator
//! raising a cap can see exactly how much headroom they are spending.
//!
//! # Who signs matters more than it looks
//!
//! On the OAuth paths the provider signs with its own DKIM key, so the product
//! cannot fix a signing problem — it can only detect and explain it. That is
//! what [`MailboxProvider::signs_outbound`] is for, and it is why the DKIM
//! checker's remediation text differs per provider.

use crate::rotation::esp::EspFamily;

/// How a mailbox is connected. Mirrors the `mailbox.provider` check constraint
/// in `backend/migrations/0083_provider_tenants_mailboxes.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MailboxProvider {
    /// Google Workspace over OAuth (Gmail API or SMTP `XOAUTH2`).
    GoogleOauth,
    /// Google Workspace with an app password over SMTP/IMAP.
    GoogleAppPassword,
    /// Microsoft 365 over OAuth (Graph or SMTP `XOAUTH2`).
    MicrosoftOauth,
    /// A generic IMAP + SMTP mailbox.
    ImapSmtp,
    /// An SMTP relay for sending with IMAP elsewhere for receiving.
    SmtpRelayImap,
}

impl MailboxProvider {
    /// Every provider.
    pub const ALL: &'static [Self] = &[
        Self::GoogleOauth,
        Self::GoogleAppPassword,
        Self::MicrosoftOauth,
        Self::ImapSmtp,
        Self::SmtpRelayImap,
    ];

    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoogleOauth => "google_oauth",
            Self::GoogleAppPassword => "google_app_password",
            Self::MicrosoftOauth => "microsoft_oauth",
            Self::ImapSmtp => "imap_smtp",
            Self::SmtpRelayImap => "smtp_relay_imap",
        }
    }

    /// Parse from the schema's spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|provider| provider.as_str() == value)
            .copied()
    }

    /// The ESP family for routing decisions.
    #[must_use]
    pub fn esp_family(self) -> EspFamily {
        match self {
            Self::GoogleOauth | Self::GoogleAppPassword => EspFamily::Google,
            Self::MicrosoftOauth => EspFamily::Microsoft,
            Self::ImapSmtp | Self::SmtpRelayImap => EspFamily::Unknown,
        }
    }

    /// Do **we** apply the DKIM signature on this path?
    ///
    /// `false` for the OAuth paths, where the provider signs with its own key
    /// and our job is verification and remediation guidance rather than
    /// signing.
    #[must_use]
    pub const fn signs_outbound(self) -> bool {
        matches!(self, Self::ImapSmtp | Self::SmtpRelayImap)
    }

    /// Is a PTR / forward-confirmed reverse DNS check actionable here?
    ///
    /// Only where the operator controls the egress IP. Showing a red PTR
    /// failure for a Gmail OAuth mailbox is noise: the IP is Google's, it is
    /// correct, and the operator cannot change it.
    #[must_use]
    pub const fn ptr_is_actionable(self) -> bool {
        matches!(self, Self::ImapSmtp | Self::SmtpRelayImap)
    }

    /// Does this path support OAuth token refresh, so an expiry is
    /// `needs_reauth` rather than a credential error?
    #[must_use]
    pub const fn uses_oauth(self) -> bool {
        matches!(self, Self::GoogleOauth | Self::MicrosoftOauth)
    }

    /// The default per-mailbox daily cap this product ships. `[PRODUCT]`
    #[must_use]
    pub const fn default_daily_cap(self) -> u32 {
        // Deliberately the same on every path today. Kept as a per-provider
        // function because the moment one provider's ceiling moves, this is
        // where the difference belongs — and a caller that reads it per
        // provider will not need changing.
        match self {
            Self::GoogleOauth
            | Self::GoogleAppPassword
            | Self::MicrosoftOauth
            | Self::ImapSmtp
            | Self::SmtpRelayImap => 50,
        }
    }

    /// The default minimum gap between sends, in seconds. `[PRODUCT]`
    ///
    /// Provider-independent today; a method rather than a constant so a
    /// provider-specific pace can be introduced without changing callers.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "the receiver is the extension point: pacing is per provider even where the current numbers agree"
    )]
    pub const fn default_min_gap_seconds(self) -> u32 {
        DEFAULT_MIN_GAP_SECONDS
    }

    /// The provider's own published ceiling, when it has one. `[VENDOR]`
    #[must_use]
    pub const fn published_ceiling(self) -> Option<ProviderCeiling> {
        match self {
            Self::GoogleOauth | Self::GoogleAppPassword => Some(ProviderCeiling {
                messages_per_day: Some(2_000),
                external_recipients_per_day: Some(3_000),
                messages_per_minute: None,
                source: "Google Workspace sending limits, per user per rolling 24 hours.",
            }),
            Self::MicrosoftOauth => Some(ProviderCeiling {
                messages_per_day: None,
                external_recipients_per_day: Some(10_000),
                messages_per_minute: Some(30),
                source: "Exchange Online per-mailbox recipient and message rate limits.",
            }),
            Self::ImapSmtp | Self::SmtpRelayImap => None,
        }
    }
}

/// A provider's published limits. Every field is `[VENDOR]`; `None` means the
/// provider publishes no number, **not** that there is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCeiling {
    /// Messages per rolling 24 hours.
    pub messages_per_day: Option<u32>,
    /// External recipients per rolling 24 hours.
    pub external_recipients_per_day: Option<u32>,
    /// Messages per minute.
    pub messages_per_minute: Option<u32>,
    /// Where the number comes from, for the tooltip. Attribution is not
    /// decoration: these are the vendor's numbers, not ours.
    pub source: &'static str,
}

/// The default minimum gap between two sends from one mailbox, in seconds.
/// `[PRODUCT]`
pub const DEFAULT_MIN_GAP_SECONDS: u32 = 90;

/// A Google Workspace trial account's much lower ceiling. `[VENDOR]`
pub const GOOGLE_TRIAL_MESSAGES_PER_DAY: u32 = 500;

/// The default cap for a trial Workspace. `[PRODUCT]`
pub const GOOGLE_TRIAL_DEFAULT_CAP: u32 = 25;

/// Mail from a Microsoft `onmicrosoft.com` (MOERA) domain is throttled to this
/// many external messages per rolling 24 hours. `[VENDOR]`
pub const MICROSOFT_MOERA_EXTERNAL_PER_DAY: u32 = 100;

/// Why a mailbox is refused or warned about at connect time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectAdvice {
    /// Fine to use.
    Ok,
    /// Usable, with something the operator should know.
    Warn(&'static str),
    /// Refused by default; the operator may override with an acknowledgement.
    Blocked(&'static str),
}

impl ConnectAdvice {
    /// Is this address allowed to send campaigns without an override?
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        !matches!(self, Self::Blocked(_))
    }
}

/// Consumer mailbox domains that are blocked for campaign sending by default.
/// `[PRODUCT]`
///
/// Their limits are lower, unpublished, and enforced by account suspension. A
/// tool that lets somebody run cold outreach from `@gmail.com` is not being
/// permissive, it is arranging for their personal mail to stop working.
pub const CONSUMER_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "ymail.com",
    "aol.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
    "gmx.net",
    "web.de",
    "mail.com",
    "zoho.com",
    "yandex.ru",
    "qq.com",
];

/// Advice for connecting a mailbox at `address` on `provider`.
#[must_use]
pub fn connect_advice(address: &str, provider: MailboxProvider) -> ConnectAdvice {
    let domain = address
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if CONSUMER_DOMAINS.contains(&domain.as_str()) {
        return ConnectAdvice::Blocked(
            "Consumer mailboxes have low, unpublished sending limits enforced by account \
             suspension. Use a mailbox on a domain you own.",
        );
    }
    if domain.ends_with(".onmicrosoft.com") {
        return ConnectAdvice::Warn(
            "Microsoft throttles the default onmicrosoft.com domain to 100 external messages a \
             day. Add and verify your own domain before sending campaigns.",
        );
    }
    if provider == MailboxProvider::GoogleAppPassword {
        return ConnectAdvice::Warn(
            "App passwords bypass OAuth and stop working when 2-step verification policy \
             changes. OAuth is the durable connection.",
        );
    }
    if provider == MailboxProvider::SmtpRelayImap {
        return ConnectAdvice::Warn(
            "A relay signs and sends from its own infrastructure; reverse DNS and IP reputation \
             are the relay's, not yours. Check the relay's own authentication guidance.",
        );
    }
    ConnectAdvice::Ok
}

/// Detect a Microsoft default-domain (MOERA) address.
#[must_use]
pub fn is_moera_domain(address_or_domain: &str) -> bool {
    let lowered = address_or_domain.to_ascii_lowercase();
    let domain = lowered
        .rsplit_once('@')
        .map_or(lowered.as_str(), |(_, domain)| domain);
    domain == "onmicrosoft.com" || domain.ends_with(".onmicrosoft.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_provider_round_trips_and_matches_the_schema_spelling() {
        for provider in MailboxProvider::ALL {
            assert_eq!(MailboxProvider::parse(provider.as_str()), Some(*provider));
        }
        // The exact strings the migration's check constraint permits.
        let schema = [
            "google_oauth",
            "google_app_password",
            "microsoft_oauth",
            "imap_smtp",
            "smtp_relay_imap",
        ];
        for value in schema {
            assert!(
                MailboxProvider::parse(value).is_some(),
                "{value} is in the schema but not in the enum"
            );
        }
        assert_eq!(MailboxProvider::ALL.len(), schema.len());
    }

    #[test]
    fn only_the_generic_paths_sign_their_own_mail() {
        assert!(!MailboxProvider::GoogleOauth.signs_outbound());
        assert!(!MailboxProvider::MicrosoftOauth.signs_outbound());
        assert!(MailboxProvider::ImapSmtp.signs_outbound());
        assert!(MailboxProvider::SmtpRelayImap.signs_outbound());
    }

    #[test]
    fn ptr_is_only_checked_where_it_is_actionable() {
        assert!(!MailboxProvider::GoogleOauth.ptr_is_actionable());
        assert!(!MailboxProvider::MicrosoftOauth.ptr_is_actionable());
        assert!(MailboxProvider::ImapSmtp.ptr_is_actionable());
    }

    #[test]
    fn defaults_sit_far_below_the_published_ceilings() {
        for provider in MailboxProvider::ALL {
            let Some(ceiling) = provider.published_ceiling() else {
                continue;
            };
            if let Some(published) = ceiling.messages_per_day {
                assert!(
                    provider.default_daily_cap() * 10 < published,
                    "{}'s default is not an order of magnitude below its ceiling",
                    provider.as_str()
                );
            }
            assert!(!ceiling.source.is_empty(), "a vendor number needs a source");
        }
    }

    #[test]
    fn esp_families_map_to_the_rotation_taxonomy() {
        assert_eq!(MailboxProvider::GoogleOauth.esp_family(), EspFamily::Google);
        assert_eq!(
            MailboxProvider::MicrosoftOauth.esp_family(),
            EspFamily::Microsoft
        );
        assert_eq!(MailboxProvider::ImapSmtp.esp_family(), EspFamily::Unknown);
    }

    #[test]
    fn consumer_mailboxes_are_blocked_by_default() {
        let advice = connect_advice("someone@gmail.com", MailboxProvider::GoogleOauth);
        assert!(!advice.is_allowed());
        assert!(matches!(advice, ConnectAdvice::Blocked(_)));

        assert!(connect_advice("someone@example.com", MailboxProvider::GoogleOauth).is_allowed());
    }

    #[test]
    fn the_microsoft_default_domain_is_flagged() {
        assert!(is_moera_domain("user@contoso.onmicrosoft.com"));
        assert!(is_moera_domain("contoso.onmicrosoft.com"));
        assert!(!is_moera_domain("user@contoso.com"));

        let advice = connect_advice(
            "user@contoso.onmicrosoft.com",
            MailboxProvider::MicrosoftOauth,
        );
        assert!(advice.is_allowed(), "usable, but the operator must be told");
        match advice {
            ConnectAdvice::Warn(text) => assert!(text.contains("100")),
            _ => panic!("expected a warning about the MOERA throttle"),
        }
    }

    #[test]
    fn app_passwords_and_relays_warn_without_blocking() {
        for provider in [
            MailboxProvider::GoogleAppPassword,
            MailboxProvider::SmtpRelayImap,
        ] {
            let advice = connect_advice("user@example.com", provider);
            assert!(advice.is_allowed());
            assert!(matches!(advice, ConnectAdvice::Warn(_)));
        }
    }

    #[test]
    fn oauth_paths_are_identified() {
        assert!(MailboxProvider::GoogleOauth.uses_oauth());
        assert!(MailboxProvider::MicrosoftOauth.uses_oauth());
        assert!(!MailboxProvider::GoogleAppPassword.uses_oauth());
        assert!(!MailboxProvider::ImapSmtp.uses_oauth());
    }
}
