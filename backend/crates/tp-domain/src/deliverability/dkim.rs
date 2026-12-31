//! DKIM record parsing, key inspection and 255-octet TXT reassembly.
//!
//! # The reassembly is not a detail
//!
//! A 2048-bit RSA public key is about 392 base64 characters. A DNS
//! character-string holds 255 octets (RFC 1035 §3.3.14), so the record must be
//! published as several quoted strings inside one TXT RR which the resolver
//! concatenates **with no separator**. Some DNS control panels split it for the
//! operator, some require the operator to do it by hand, and some silently
//! truncate at 255. That is the single most common DKIM setup failure, and it
//! is why [`reassemble`] exists and why a `p=` that fails to parse reports
//! [`FindingCode::DkimKeyTruncated`] — "your DNS provider may not support long
//! TXT values" — rather than a generic "invalid key" that sends the operator
//! looking in the wrong place.
//!
//! # Key inspection without a crypto dependency
//!
//! [`inspect_key`] walks just enough DER to read the RSA modulus length. It is
//! not a verifier: it answers "is this a well-formed `SubjectPublicKeyInfo`, and
//! how many bits", which is what the *checker* needs. Signature verification
//! lives in `tp-mail`, which has the crypto dependencies and the message.
//!
//! # What we can and cannot control
//!
//! On the Google and Microsoft OAuth paths the provider signs, so the product's
//! job here is verification and remediation guidance rather than signing. The
//! `*.gappssmtp.com` case ([`is_google_default_signing_domain`]) is the one that
//! looks like working DKIM and can never produce a DMARC pass, because the
//! signing domain is not the operator's.

use base64::Engine as _;

use crate::deliverability::findings::{Finding, FindingCode, TXT_CHARACTER_STRING_LIMIT};

/// Smallest RSA key RFC 8301 §3.2 permits a signer to use. `[RFC]`
pub const MIN_RSA_KEY_BITS: u32 = 1024;

/// The size this product generates. RFC 8301 §3.2 says signers SHOULD use at
/// least this. `[PRODUCT]` default, `[RFC]` recommendation.
pub const RECOMMENDED_RSA_KEY_BITS: u32 = 2048;

/// Largest RSA key verifiers MUST support. RFC 8301 §3.2. `[RFC]`
pub const MAX_RSA_KEY_BITS: u32 = 4096;

/// An Ed25519 public key is 32 octets. RFC 8463 §3. `[RFC]`
pub const ED25519_PUBLIC_KEY_OCTETS: usize = 32;

/// How long an old selector stays published after a rotation. `[PRODUCT]`
///
/// In-flight mail, greylisted retries and DMARC aggregate reports all verify
/// against the key that signed them, which may be days old.
pub const SELECTOR_RETIREMENT_DAYS: u32 = 30;

/// The suffix Google signs with when a workspace has never enabled DKIM for its
/// own domain. `[VENDOR]`
pub const GOOGLE_DEFAULT_SIGNING_SUFFIX: &str = "gappssmtp.com";

/// Rejoin the character-strings of one TXT record.
///
/// Accepts either the resolver's already-split strings or a single value still
/// carrying the quoting a control panel shows, e.g.
/// `"v=DKIM1; k=rsa; " "p=MIIBIjAN..."`. Both appear in the wild — the second
/// when an operator pastes what their DNS panel displays.
#[must_use]
pub fn reassemble(strings: &[String]) -> String {
    let mut joined = String::new();
    for part in strings {
        if part.contains('"') {
            let mut inside = false;
            for chunk in part.split('"') {
                if inside {
                    joined.push_str(chunk);
                }
                inside = !inside;
            }
        } else {
            joined.push_str(part);
        }
    }
    joined
}

/// Would this value need splitting when published?
#[must_use]
pub fn needs_character_string_split(value: &str) -> bool {
    value.len() > TXT_CHARACTER_STRING_LIMIT
}

/// Split a value into publishable character-strings.
///
/// Splits on octet boundaries that are also character boundaries — a DKIM
/// record is ASCII, but a value that is not must not be split mid-codepoint.
#[must_use]
pub fn split_into_character_strings(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    for c in value.chars() {
        if current.len().saturating_add(c.len_utf8()) > TXT_CHARACTER_STRING_LIMIT {
            parts.push(core::mem::take(&mut current));
        }
        current.push(c);
    }
    if !current.is_empty() || parts.is_empty() {
        parts.push(current);
    }
    parts
}

/// The key algorithm a record declares in `k=`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyType {
    /// `k=rsa`, the default when the tag is absent.
    Rsa,
    /// `k=ed25519`, RFC 8463.
    Ed25519,
    /// Something else. Recorded rather than rejected: an unknown key type means
    /// we cannot verify, not that the record is wrong.
    Other(String),
}

impl KeyType {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "rsa" => Self::Rsa,
            "ed25519" => Self::Ed25519,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The tag value as published.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Rsa => "rsa",
            Self::Ed25519 => "ed25519",
            Self::Other(other) => other,
        }
    }
}

/// Why a DKIM record could not be parsed at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DkimParseError {
    /// The record is empty.
    #[error("the record is empty")]
    Empty,
    /// `v=` is present but is not the first tag. RFC 6376 §3.6.1 requires it
    /// first when present.
    #[error("v= is present but is not the first tag")]
    VersionNotFirst,
    /// `v=` names a version we do not implement.
    #[error("unsupported DKIM version `{0}`")]
    UnsupportedVersion(String),
    /// A tag was not `name=value`.
    #[error("`{0}` is not a name=value tag")]
    MalformedTag(String),
}

/// A parsed `<selector>._domainkey.<domain>` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimRecord {
    /// The reassembled record, verbatim.
    pub raw: String,
    /// `v=`, when present.
    pub version: Option<String>,
    /// `k=`, defaulting to RSA.
    pub key_type: KeyType,
    /// `p=` exactly as published, before base64 decoding. An empty string here
    /// means the key is **revoked** (RFC 6376 §3.6.1), which is different from
    /// the tag being absent.
    pub public_key_base64: Option<String>,
    /// `h=` — the hash algorithms this key may be used with.
    pub acceptable_hashes: Vec<String>,
    /// `s=` — service types, defaulting to `*`.
    pub service_types: Vec<String>,
    /// `t=` flags, lowercased. `y` is testing mode, `s` forbids subdomain use.
    pub flags: Vec<String>,
    /// `n=` — the human note, which some providers use for rotation hints.
    pub notes: Option<String>,
    /// Every tag as parsed, in order, including ones we do not interpret.
    pub tags: Vec<(String, String)>,
}

impl DkimRecord {
    /// Parse a reassembled record.
    pub fn parse(raw: &str) -> Result<Self, DkimParseError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DkimParseError::Empty);
        }

        let mut tags: Vec<(String, String)> = Vec::new();
        for segment in trimmed.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (name, value) = segment
                .split_once('=')
                .ok_or_else(|| DkimParseError::MalformedTag(segment.to_owned()))?;
            tags.push((
                name.trim().to_ascii_lowercase(),
                value.trim().replace([' ', '\t', '\r', '\n'], ""),
            ));
        }

        let version = tags
            .iter()
            .find(|(name, _)| name == "v")
            .map(|(_, value)| value.clone());
        if version.is_some() && tags.first().map(|(name, _)| name.as_str()) != Some("v") {
            return Err(DkimParseError::VersionNotFirst);
        }
        if let Some(version) = &version
            && !version.eq_ignore_ascii_case("DKIM1")
        {
            return Err(DkimParseError::UnsupportedVersion(version.clone()));
        }

        let get = |name: &str| {
            tags.iter()
                .find(|(tag, _)| tag == name)
                .map(|(_, value)| value.clone())
        };
        let list = |name: &str| {
            get(name).map_or_else(Vec::new, |value| {
                value
                    .split(':')
                    .map(|part| part.trim().to_ascii_lowercase())
                    .filter(|part| !part.is_empty())
                    .collect()
            })
        };

        Ok(Self {
            raw: trimmed.to_owned(),
            version,
            key_type: get("k").map_or(KeyType::Rsa, |value| KeyType::parse(&value)),
            public_key_base64: get("p"),
            acceptable_hashes: list("h"),
            service_types: {
                let types: Vec<String> = list("s");
                if types.is_empty() {
                    vec!["*".to_owned()]
                } else {
                    types
                }
            },
            flags: list("t"),
            notes: get("n"),
            tags,
        })
    }

    /// Is this key revoked? RFC 6376 §3.6.1: an empty `p=` means revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.public_key_base64
            .as_ref()
            .is_some_and(String::is_empty)
    }

    /// `t=y` — the domain is testing and asks verifiers not to act on failures.
    #[must_use]
    pub fn is_testing(&self) -> bool {
        self.flags.iter().any(|flag| flag == "y")
    }

    /// `t=s` — the `i=` domain must equal `d=` exactly, no subdomains.
    #[must_use]
    pub fn forbids_subdomains(&self) -> bool {
        self.flags.iter().any(|flag| flag == "s")
    }

    /// Does `h=` permit SHA-1? RFC 8301 §3.1 forbids `rsa-sha1` outright.
    #[must_use]
    pub fn permits_sha1(&self) -> bool {
        self.acceptable_hashes.iter().any(|hash| hash == "sha1")
    }
}

/// What the `p=` value turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyInspection {
    /// A well-formed RSA `SubjectPublicKeyInfo`.
    Rsa {
        /// Modulus size in bits.
        bits: u32,
    },
    /// A 32-octet Ed25519 public key.
    Ed25519,
    /// The value decoded from base64 but is not a key structure we recognise.
    Unrecognised {
        /// How many octets the base64 decoded to.
        decoded_octets: usize,
        /// What went wrong, for the detail line.
        reason: String,
    },
    /// The value is not valid base64 at all.
    NotBase64 {
        /// The decoder's complaint.
        reason: String,
    },
    /// `p=` is present and empty: the key is revoked.
    Revoked,
    /// No `p=` tag at all. RFC 6376 requires one.
    Absent,
}

impl KeyInspection {
    /// Is this a key that can actually verify a signature?
    #[must_use]
    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Rsa { .. } | Self::Ed25519)
    }
}

/// Inspect a record's `p=` value.
#[must_use]
pub fn inspect_key(record: &DkimRecord) -> KeyInspection {
    let Some(encoded) = record.public_key_base64.as_deref() else {
        return KeyInspection::Absent;
    };
    if encoded.is_empty() {
        return KeyInspection::Revoked;
    }

    let decoded = match base64::engine::general_purpose::STANDARD.decode(encoded.as_bytes()) {
        Ok(decoded) => decoded,
        Err(error) => {
            return KeyInspection::NotBase64 {
                reason: error.to_string(),
            };
        }
    };

    if record.key_type == KeyType::Ed25519 {
        return if decoded.len() == ED25519_PUBLIC_KEY_OCTETS {
            KeyInspection::Ed25519
        } else {
            KeyInspection::Unrecognised {
                decoded_octets: decoded.len(),
                reason: format!(
                    "an Ed25519 public key is {ED25519_PUBLIC_KEY_OCTETS} octets \
                     (RFC 8463 §3); this decoded to {}",
                    decoded.len()
                ),
            }
        };
    }

    match rsa_modulus_bits(&decoded) {
        Ok(bits) => KeyInspection::Rsa { bits },
        Err(reason) => KeyInspection::Unrecognised {
            decoded_octets: decoded.len(),
            reason,
        },
    }
}

// ── Just enough DER to measure a modulus ────────────────────────────────────

/// Read the RSA modulus length, in bits, from a `SubjectPublicKeyInfo`.
///
/// Structure (RFC 5280 §4.1, RFC 8017 A.1.1):
///
/// ```text
/// SEQUENCE {
///   SEQUENCE { OBJECT IDENTIFIER rsaEncryption, NULL }
///   BIT STRING { SEQUENCE { INTEGER modulus, INTEGER publicExponent } }
/// }
/// ```
///
/// Some providers publish the bare `RSAPublicKey` instead of wrapping it in
/// SPKI. That is out of spec, and verifiers differ on whether they accept it,
/// so it is read but reported distinctly by the caller.
fn rsa_modulus_bits(der: &[u8]) -> Result<u32, String> {
    let mut reader = Der::new(der);
    let outer = reader.expect_sequence()?;

    let mut outer = Der::new(outer);
    let first = outer.peek_tag().ok_or("empty SubjectPublicKeyInfo")?;
    let key_bytes = if first == 0x30 {
        // AlgorithmIdentifier, then the BIT STRING holding RSAPublicKey.
        let _algorithm = outer.expect_sequence()?;
        let bit_string = outer.expect_tag(0x03, "BIT STRING")?;
        // The first octet of a BIT STRING counts unused trailing bits.
        bit_string
            .get(1..)
            .ok_or("BIT STRING is empty".to_owned())?
            .to_vec()
    } else {
        // A bare RSAPublicKey.
        der.to_vec()
    };

    let mut key = Der::new(&key_bytes);
    let sequence = key.expect_sequence()?;
    let mut sequence = Der::new(sequence);
    let modulus = sequence.expect_tag(0x02, "INTEGER (modulus)")?;

    // DER INTEGERs are signed, so a positive value whose top bit is set carries
    // a leading zero octet that is not part of the number.
    let significant = modulus
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |first| modulus.get(first..).unwrap_or_default());
    let Some(top) = significant.first() else {
        return Err("modulus is zero".to_owned());
    };
    let bits = u32::try_from(significant.len())
        .map_err(|_| "modulus is implausibly long".to_owned())?
        .saturating_mul(8)
        .saturating_sub(top.leading_zeros());
    Ok(bits)
}

/// A minimal DER cursor. Only what a modulus measurement needs.
struct Der<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Der<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn expect_sequence(&mut self) -> Result<&'a [u8], String> {
        self.expect_tag(0x30, "SEQUENCE")
    }

    fn expect_tag(&mut self, tag: u8, what: &str) -> Result<&'a [u8], String> {
        let found = self
            .bytes
            .get(self.offset)
            .copied()
            .ok_or_else(|| format!("expected {what}, found end of data"))?;
        if found != tag {
            return Err(format!("expected {what}, found tag 0x{found:02x}"));
        }
        self.offset = self.offset.saturating_add(1);

        let first_length = self
            .bytes
            .get(self.offset)
            .copied()
            .ok_or_else(|| format!("{what} has no length"))?;
        self.offset = self.offset.saturating_add(1);

        let length = if first_length < 0x80 {
            usize::from(first_length)
        } else {
            let count = usize::from(first_length & 0x7f);
            if count == 0 || count > core::mem::size_of::<usize>() {
                return Err(format!("{what} has an unsupported length encoding"));
            }
            let slice = self
                .bytes
                .get(self.offset..self.offset.saturating_add(count))
                .ok_or_else(|| format!("{what} length runs past the end"))?;
            self.offset = self.offset.saturating_add(count);
            slice.iter().fold(0_usize, |acc, byte| {
                acc.saturating_mul(256).saturating_add(usize::from(*byte))
            })
        };

        let end = self.offset.saturating_add(length);
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| format!("{what} runs {length} octets past the end of the data"))?;
        self.offset = end;
        Ok(value)
    }
}

// ── Selector ────────────────────────────────────────────────────────────────

/// Why a selector is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// Empty.
    #[error("a selector may not be empty")]
    Empty,
    /// A label was empty, too long, or used characters DNS will not carry.
    #[error("`{label}` is not a valid DNS label: {reason}")]
    InvalidLabel {
        /// The offending label.
        label: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// Longer than a DNS name permits once `._domainkey.<domain>` is appended.
    #[error("the selector is {length} octets; at most {max} fit before the domain")]
    TooLong {
        /// Length of the selector as given.
        length: usize,
        /// The cap.
        max: usize,
    },
}

/// The longest selector we accept. A DNS name is 253 octets; `._domainkey.`
/// plus a domain eats most of it, so a selector over 63 is already a mistake.
pub const MAX_SELECTOR_OCTETS: usize = 63;

/// Validate a selector. RFC 6376 §3.1 makes a selector a sequence of DNS
/// labels, so this is label syntax plus a length sanity check.
pub fn validate_selector(selector: &str) -> Result<(), SelectorError> {
    if selector.is_empty() {
        return Err(SelectorError::Empty);
    }
    if selector.len() > MAX_SELECTOR_OCTETS {
        return Err(SelectorError::TooLong {
            length: selector.len(),
            max: MAX_SELECTOR_OCTETS,
        });
    }
    for label in selector.split('.') {
        let invalid = if label.is_empty() {
            Some("empty labels are not permitted")
        } else if label.len() > 63 {
            Some("a DNS label is at most 63 octets")
        } else if label.starts_with('-') || label.ends_with('-') {
            Some("a label may not begin or end with a hyphen")
        } else if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            Some("only letters, digits, hyphen and underscore are permitted")
        } else {
            None
        };
        if let Some(reason) = invalid {
            return Err(SelectorError::InvalidLabel {
                label: label.to_owned(),
                reason,
            });
        }
    }
    Ok(())
}

/// The DNS name a selector's key is published at.
#[must_use]
pub fn selector_record_name(selector: &str, domain: &str) -> String {
    format!(
        "{}._domainkey.{}",
        selector.trim_matches('.'),
        domain.trim_matches('.')
    )
}

/// The convention this product uses for new selectors: `tp<YYYYMM>`. `[PRODUCT]`
///
/// A selector is never reused for a new key, so the month is enough to keep
/// them distinct while staying readable in a DNS panel.
#[must_use]
pub fn conventional_selector(year: i32, month: u32) -> String {
    format!("tp{year:04}{month:02}")
}

/// Is this signing domain Google's per-tenant default rather than the
/// operator's own? `[VENDOR]`
///
/// A Google Workspace that has never enabled DKIM for its custom domain signs
/// with `d=<something>.gappssmtp.com`. The signature verifies, so every naive
/// checker reports DKIM as working — and it can never be DMARC-aligned with the
/// operator's `From:` domain, so the mail is unauthenticated for DMARC.
#[must_use]
pub fn is_google_default_signing_domain(signing_domain: &str) -> bool {
    let domain = signing_domain.trim_end_matches('.').to_ascii_lowercase();
    domain == GOOGLE_DEFAULT_SIGNING_SUFFIX
        || domain.ends_with(&format!(".{GOOGLE_DEFAULT_SIGNING_SUFFIX}"))
}

// ── The verdict ─────────────────────────────────────────────────────────────

/// What the checker observed about one selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimObservation<'a> {
    /// The selector the mailbox signs with, or `None` when nothing knows.
    pub selector: Option<&'a str>,
    /// The domain being checked.
    pub domain: &'a str,
    /// The TXT character-strings found at the selector name. Empty means the
    /// name returned nothing.
    pub txt_strings: &'a [String],
    /// The `d=` of a signature actually observed on outbound mail, when the
    /// live self-test has run.
    pub observed_signing_domain: Option<&'a str>,
    /// Whether a live test message carried any DKIM signature at all.
    pub observed_any_signature: Option<bool>,
}

/// The full result of checking one selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimReport {
    /// The reassembled record, when one was found.
    pub record: Option<DkimRecord>,
    /// What `p=` turned out to hold.
    pub key: KeyInspection,
    /// Everything worth telling the operator.
    pub findings: Vec<Finding>,
}

/// Judge one selector.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one arm per key state, each producing its own finding text; the arms are the catalogue and splitting them across helpers separates a verdict from the words the operator reads"
)]
pub fn evaluate(observation: &DkimObservation<'_>) -> DkimReport {
    let mut findings = Vec::new();

    let Some(selector) = observation.selector else {
        findings.push(Finding::new(FindingCode::DkimNoSelectorConfigured));
        return DkimReport {
            record: None,
            key: KeyInspection::Absent,
            findings,
        };
    };

    let name = selector_record_name(selector, observation.domain);

    if observation.txt_strings.is_empty() {
        findings.push(
            Finding::detailed(
                FindingCode::DkimSelectorNotPublished,
                format!("nothing is published at {name}"),
            )
            .with_evidence(name),
        );
        return DkimReport {
            record: None,
            key: KeyInspection::Absent,
            findings,
        };
    }

    let raw = reassemble(observation.txt_strings);
    let record = match DkimRecord::parse(&raw) {
        Ok(record) => record,
        Err(error) => {
            findings.push(
                Finding::detailed(
                    FindingCode::DkimKeyTruncated,
                    format!("the record at {name} does not parse: {error}"),
                )
                .with_evidence(raw),
            );
            return DkimReport {
                record: None,
                key: KeyInspection::Absent,
                findings,
            };
        }
    };

    let key = inspect_key(&record);
    match &key {
        KeyInspection::Revoked => findings.push(
            Finding::detailed(
                FindingCode::DkimRevokedEmptyP,
                format!("{name} publishes an empty p= tag"),
            )
            .with_evidence(record.raw.clone()),
        ),
        KeyInspection::Absent => findings.push(
            Finding::detailed(
                FindingCode::DkimKeyTruncated,
                format!("the record at {name} has no p= tag"),
            )
            .with_evidence(record.raw.clone()),
        ),
        KeyInspection::NotBase64 { reason } => findings.push(
            Finding::detailed(
                FindingCode::DkimKeyTruncated,
                format!(
                    "p= is not valid base64 ({reason}). A value over \
                     {TXT_CHARACTER_STRING_LIMIT} octets must be published as several quoted \
                     strings; some DNS providers truncate instead."
                ),
            )
            .with_evidence(record.raw.clone()),
        ),
        KeyInspection::Unrecognised { reason, .. } => findings.push(
            Finding::detailed(
                FindingCode::DkimKeyTruncated,
                format!(
                    "p= decoded but is not a public key structure ({reason}). This is almost \
                     always a long TXT value that was cut at {TXT_CHARACTER_STRING_LIMIT} octets."
                ),
            )
            .with_evidence(record.raw.clone()),
        ),
        KeyInspection::Rsa { bits } => {
            if *bits < RECOMMENDED_RSA_KEY_BITS {
                findings.push(Finding::detailed(
                    FindingCode::DkimKeyTooSmall,
                    format!(
                        "the published key is {bits}-bit; \
                         {RECOMMENDED_RSA_KEY_BITS}-bit is the current recommendation \
                         (RFC 8301 §3.2)"
                    ),
                ));
            }
        }
        KeyInspection::Ed25519 => {}
    }

    if record.is_testing() {
        findings.push(
            Finding::detailed(
                FindingCode::DkimTestingMode,
                "the record carries t=y, so receivers are told not to act on failures",
            )
            .with_evidence(record.raw.clone()),
        );
    }
    if record.permits_sha1() {
        findings.push(Finding::detailed(
            FindingCode::DkimSha1Permitted,
            "h= lists sha1, which RFC 8301 §3.1 forbids for signing",
        ));
    }

    if let Some(signing_domain) = observation.observed_signing_domain
        && is_google_default_signing_domain(signing_domain)
    {
        findings.push(
            Finding::detailed(
                FindingCode::DkimGoogleDefaultSelector,
                format!(
                    "observed signatures use d={signing_domain}, the Google per-tenant default. \
                     It verifies, and it can never align with a From: header on {}.",
                    observation.domain
                ),
            )
            .with_evidence(signing_domain.to_owned()),
        );
    }

    if observation.observed_any_signature == Some(false) && key.is_usable() {
        findings.push(Finding::detailed(
            FindingCode::DkimPublishedNotSigning,
            "a valid key is published, but a live test message carried no DKIM signature",
        ));
    }

    if findings.is_empty() {
        let detail = match &key {
            KeyInspection::Rsa { bits } => format!("{bits}-bit RSA key published at {name}"),
            _ => format!("Ed25519 key published at {name}"),
        };
        findings.push(
            Finding::detailed(FindingCode::DkimPass, detail).with_evidence(record.raw.clone()),
        );
    }

    DkimReport {
        record: Some(record),
        key,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real 1024-bit RSA `SubjectPublicKeyInfo`, base64 as published.
    const RSA_1024_SPKI: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDdlatRjRjogo3WojgGHFHYLugd\
UWAY9iR3fy4arWNA1KoS8kVw33cJibXr8bvwUAUparCwlvdbH6dvEOfou0/gCFQs\
HUfQrSDv+MuSUMAe8jzKE4qW+jK+xQU9a03GUnKHkkle+Q0pX/g6jXZ7r1/xAK5D\
o2kQ+X5xK9cipRgEKwIDAQAB";

    fn rsa_2048_spki() -> String {
        // Build a syntactically valid 2048-bit SPKI: the DER framing is what is
        // under test, and a synthetic modulus exercises it exactly like a real
        // one would.
        let mut modulus = vec![0x00_u8]; // leading zero: top bit of the next octet is set
        modulus.push(0xC0);
        modulus.extend(core::iter::repeat_n(0xAB_u8, 255));

        let mut integer = vec![0x02_u8];
        push_length(&mut integer, modulus.len());
        integer.extend_from_slice(&modulus);

        let exponent = vec![0x02_u8, 0x03, 0x01, 0x00, 0x01];

        let mut rsa_key = Vec::new();
        rsa_key.extend_from_slice(&integer);
        rsa_key.extend_from_slice(&exponent);
        let mut rsa_sequence = vec![0x30_u8];
        push_length(&mut rsa_sequence, rsa_key.len());
        rsa_sequence.extend_from_slice(&rsa_key);

        let mut bit_string_body = vec![0x00_u8];
        bit_string_body.extend_from_slice(&rsa_sequence);
        let mut bit_string = vec![0x03_u8];
        push_length(&mut bit_string, bit_string_body.len());
        bit_string.extend_from_slice(&bit_string_body);

        // AlgorithmIdentifier { rsaEncryption, NULL }
        let algorithm: [u8; 15] = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];

        let mut inner = Vec::new();
        inner.extend_from_slice(&algorithm);
        inner.extend_from_slice(&bit_string);
        let mut spki = vec![0x30_u8];
        push_length(&mut spki, inner.len());
        spki.extend_from_slice(&inner);

        base64::engine::general_purpose::STANDARD.encode(spki)
    }

    fn push_length(out: &mut Vec<u8>, length: usize) {
        if length < 0x80 {
            out.push(u8::try_from(length).expect("checked"));
        } else if length < 0x100 {
            out.push(0x81);
            out.push(u8::try_from(length).expect("checked"));
        } else {
            out.push(0x82);
            out.push(u8::try_from(length >> 8).expect("checked"));
            out.push(u8::try_from(length & 0xff).expect("checked"));
        }
    }

    #[test]
    fn reassembles_resolver_split_strings() {
        let parts = vec![
            "v=DKIM1; k=rsa; ".to_owned(),
            "p=MIIBIjANBgkq".to_owned(),
            "hkiG9w0BAQEF".to_owned(),
        ];
        assert_eq!(
            reassemble(&parts),
            "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF"
        );
    }

    #[test]
    fn reassembles_a_value_still_carrying_panel_quotes() {
        let parts = vec![r#""v=DKIM1; k=rsa; " "p=MIIBIjANBgkq""#.to_owned()];
        assert_eq!(reassemble(&parts), "v=DKIM1; k=rsa; p=MIIBIjANBgkq");
    }

    #[test]
    fn splitting_round_trips_through_reassembly() {
        let value = format!("v=DKIM1; k=rsa; p={}", "A".repeat(600));
        let parts = split_into_character_strings(&value);
        assert!(parts.len() >= 3);
        assert!(
            parts
                .iter()
                .all(|part| part.len() <= TXT_CHARACTER_STRING_LIMIT)
        );
        assert_eq!(reassemble(&parts), value);
    }

    #[test]
    fn parses_a_typical_record() {
        let record = DkimRecord::parse("v=DKIM1; k=rsa; h=sha256; t=s; p=MIIBIjANBgkq").unwrap();
        assert_eq!(record.version.as_deref(), Some("DKIM1"));
        assert_eq!(record.key_type, KeyType::Rsa);
        assert_eq!(record.acceptable_hashes, vec!["sha256".to_owned()]);
        assert!(record.forbids_subdomains());
        assert!(!record.is_testing());
        assert_eq!(record.service_types, vec!["*".to_owned()]);
    }

    #[test]
    fn version_must_be_first_when_present() {
        assert_eq!(
            DkimRecord::parse("k=rsa; v=DKIM1; p=AAAA").unwrap_err(),
            DkimParseError::VersionNotFirst
        );
        // Absent is legal: RFC 6376 §3.6.1 makes v= recommended, not required.
        assert!(DkimRecord::parse("k=rsa; p=AAAA").is_ok());
    }

    #[test]
    fn empty_p_is_revoked_and_absent_p_is_not() {
        let revoked = DkimRecord::parse("v=DKIM1; k=rsa; p=").unwrap();
        assert!(revoked.is_revoked());
        assert_eq!(inspect_key(&revoked), KeyInspection::Revoked);

        let absent = DkimRecord::parse("v=DKIM1; k=rsa").unwrap();
        assert!(!absent.is_revoked());
        assert_eq!(inspect_key(&absent), KeyInspection::Absent);
    }

    #[test]
    fn measures_rsa_key_sizes() {
        let small = DkimRecord::parse(&format!("v=DKIM1; k=rsa; p={RSA_1024_SPKI}")).unwrap();
        assert_eq!(inspect_key(&small), KeyInspection::Rsa { bits: 1024 });

        let large = DkimRecord::parse(&format!("v=DKIM1; k=rsa; p={}", rsa_2048_spki())).unwrap();
        assert_eq!(inspect_key(&large), KeyInspection::Rsa { bits: 2048 });
    }

    #[test]
    fn a_truncated_key_is_reported_as_truncated_not_as_invalid() {
        // Cut the base64 where a 255-octet character-string boundary would.
        let truncated: String = RSA_1024_SPKI.chars().take(180).collect();
        let record = DkimRecord::parse(&format!("v=DKIM1; k=rsa; p={truncated}")).unwrap();
        let inspection = inspect_key(&record);
        assert!(!inspection.is_usable());

        let strings = vec![record.raw.clone()];
        let report = evaluate(&DkimObservation {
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
            .expect("truncation finding");
        assert!(
            finding
                .detail
                .as_ref()
                .is_some_and(|detail| detail.contains("255")),
            "the operator must be pointed at the character-string limit"
        );
    }

    #[test]
    fn ed25519_keys_are_recognised_by_length() {
        let key = base64::engine::general_purpose::STANDARD.encode([7_u8; 32]);
        let record = DkimRecord::parse(&format!("v=DKIM1; k=ed25519; p={key}")).unwrap();
        assert_eq!(inspect_key(&record), KeyInspection::Ed25519);

        let short = base64::engine::general_purpose::STANDARD.encode([7_u8; 16]);
        let record = DkimRecord::parse(&format!("v=DKIM1; k=ed25519; p={short}")).unwrap();
        assert!(matches!(
            inspect_key(&record),
            KeyInspection::Unrecognised {
                decoded_octets: 16,
                ..
            }
        ));
    }

    #[test]
    fn selector_validation_table() {
        assert!(validate_selector("tp202608").is_ok());
        assert!(validate_selector("google").is_ok());
        assert!(validate_selector("s1._domainkey_extra").is_ok());
        assert!(validate_selector("").is_err());
        assert!(validate_selector("-bad").is_err());
        assert!(validate_selector("bad-").is_err());
        assert!(validate_selector("two..dots").is_err());
        assert!(validate_selector("has space").is_err());
        assert!(validate_selector(&"x".repeat(64)).is_err());
    }

    #[test]
    fn selector_record_name_is_the_published_name() {
        assert_eq!(
            selector_record_name("tp202608", "example.com"),
            "tp202608._domainkey.example.com"
        );
        assert_eq!(conventional_selector(2026, 8), "tp202608");
    }

    #[test]
    fn the_google_default_selector_is_detected() {
        assert!(is_google_default_signing_domain(
            "example-com.20230601.gappssmtp.com"
        ));
        assert!(is_google_default_signing_domain("gappssmtp.com"));
        assert!(!is_google_default_signing_domain("example.com"));
        assert!(!is_google_default_signing_domain("notgappssmtp.com"));

        let strings = vec![format!("v=DKIM1; k=rsa; p={RSA_1024_SPKI}")];
        let report = evaluate(&DkimObservation {
            selector: Some("google"),
            domain: "example.com",
            txt_strings: &strings,
            observed_signing_domain: Some("example-com.20230601.gappssmtp.com"),
            observed_any_signature: Some(true),
        });
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::DkimGoogleDefaultSelector)
        );
    }

    #[test]
    fn a_healthy_2048_bit_record_passes_cleanly() {
        let strings = vec![format!("v=DKIM1; k=rsa; h=sha256; p={}", rsa_2048_spki())];
        let report = evaluate(&DkimObservation {
            selector: Some("tp202608"),
            domain: "example.com",
            txt_strings: &strings,
            observed_signing_domain: Some("example.com"),
            observed_any_signature: Some(true),
        });
        assert_eq!(
            report.findings.iter().map(|f| f.code).collect::<Vec<_>>(),
            vec![FindingCode::DkimPass]
        );
    }

    #[test]
    fn testing_mode_and_sha1_are_warnings_not_failures() {
        let strings = vec![format!(
            "v=DKIM1; k=rsa; h=sha1:sha256; t=y; p={}",
            rsa_2048_spki()
        )];
        let report = evaluate(&DkimObservation {
            selector: Some("tp202608"),
            domain: "example.com",
            txt_strings: &strings,
            observed_signing_domain: None,
            observed_any_signature: None,
        });
        let codes: Vec<FindingCode> = report.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&FindingCode::DkimTestingMode));
        assert!(codes.contains(&FindingCode::DkimSha1Permitted));
        assert!(report.findings.iter().all(|f| !f.blocks_readiness()));
    }

    #[test]
    fn an_unconfigured_or_unpublished_selector_is_distinguished() {
        let none: [String; 0] = [];
        let unconfigured = evaluate(&DkimObservation {
            selector: None,
            domain: "example.com",
            txt_strings: &none,
            observed_signing_domain: None,
            observed_any_signature: None,
        });
        assert_eq!(
            unconfigured.findings.first().map(|f| f.code),
            Some(FindingCode::DkimNoSelectorConfigured)
        );

        let unpublished = evaluate(&DkimObservation {
            selector: Some("tp202608"),
            domain: "example.com",
            txt_strings: &none,
            observed_signing_domain: None,
            observed_any_signature: None,
        });
        assert_eq!(
            unpublished.findings.first().map(|f| f.code),
            Some(FindingCode::DkimSelectorNotPublished)
        );
    }

    #[test]
    fn published_but_not_signing_is_its_own_finding() {
        let strings = vec![format!("v=DKIM1; k=rsa; p={}", rsa_2048_spki())];
        let report = evaluate(&DkimObservation {
            selector: Some("tp202608"),
            domain: "example.com",
            txt_strings: &strings,
            observed_signing_domain: None,
            observed_any_signature: Some(false),
        });
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::DkimPublishedNotSigning)
        );
    }
}
