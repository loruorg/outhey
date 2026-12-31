//! SPF record parsing and RFC 7208 §4.6.4 lookup accounting.
//!
//! Two jobs, and the second is the one that matters in the field.
//!
//! **Parsing** ([`SpfRecord::parse`]) turns `v=spf1 include:_spf.google.com
//! ~all` into terms, and rejects the syntax RFC 7208 §7.1 says is a
//! `permerror` — because a receiver that gets a `permerror` treats the mail as
//! unauthenticated, which under Gmail's bulk-sender rules is a rate-limit or
//! block condition.
//!
//! **Accounting** ([`SpfExpansion`]) walks the `include:` tree and charges the
//! two budgets RFC 7208 §4.6.4 imposes:
//!
//! | Budget | Limit | On exceeding |
//! |---|---|---|
//! | DNS-querying terms (`include`, `a`, `mx`, `ptr`, `exists`, and the `redirect` modifier) | [`MAX_DNS_TERMS`] = 10 | `permerror` |
//! | Void lookups (NXDOMAIN or an empty answer) | [`MAX_VOID_LOOKUPS`] = 2 | `permerror` |
//! | Address records per `mx` or `ptr` evaluation | [`MAX_ADDRESS_LOOKUPS_PER_TERM`] = 10 | `permerror` |
//!
//! `ip4`, `ip6` and `all` cost nothing. So do unknown modifiers, which RFC 7208
//! §6 says are ignored rather than fatal, and `exp=`, which §4.6.4 explicitly
//! excludes from the count.
//!
//! # Why this module drives the caller instead of calling DNS
//!
//! Expansion is adaptive: which name to query next depends on what the previous
//! answer said. That normally forces a resolver handle into the middle of the
//! algorithm, and this crate has no I/O. So [`SpfExpansion`] is a state machine
//! the caller *drives*: it asks for one name at a time via
//! [`SpfExpansion::pending`], is fed the answer via [`SpfExpansion::answer`],
//! and yields a [`SpfReport`] at the end. `tp-mail` drives it from an async
//! resolver; tests drive it from a `HashMap` in a few lines
//! ([`StaticZone`]). [`expand`] is the synchronous convenience driver over the
//! [`SpfZone`] trait.
//!
//! # What the operator sees
//!
//! [`SpfReport::includes_by_cost`] is the whole point of expanding rather than
//! counting: it says `include:_spf.google.com` costs 4 and the helpdesk costs
//! 5, which is the only form of this information anybody can act on.

use core::fmt;

use crate::deliverability::findings::{Finding, FindingCode, Remediation};

// ── Budgets ─────────────────────────────────────────────────────────────────

/// DNS-querying terms permitted per evaluation. RFC 7208 §4.6.4. `[RFC]`
pub const MAX_DNS_TERMS: u8 = 10;

/// Void lookups (NXDOMAIN or NODATA) permitted per evaluation.
/// RFC 7208 §4.6.4. `[RFC]`
pub const MAX_VOID_LOOKUPS: u8 = 2;

/// Address records one `mx` or `ptr` term may evaluate. RFC 7208 §4.6.4. `[RFC]`
pub const MAX_ADDRESS_LOOKUPS_PER_TERM: usize = 10;

/// Where the checker starts warning that the record is nearly full. `[PRODUCT]`
///
/// Not a standard. Eight of ten used means one more vendor breaks SPF, and the
/// operator wants to know before they add it rather than after.
pub const LOOKUP_WARN_THRESHOLD: u8 = 8;

/// The length above which a record no longer fits a 512-octet UDP answer.
/// RFC 7208 §3.4 makes this a SHOULD. `[RFC]`
pub const RECOMMENDED_MAX_RECORD_OCTETS: usize = 450;

/// Recursion depth cap on `include:`/`redirect=` nesting. `[PRODUCT]`
///
/// RFC 7208 has no explicit depth cap — the term budget bounds the work — but
/// a cap makes a pathological zone terminate in a defined way rather than
/// growing the frame stack until the term budget happens to run out.
pub const MAX_EXPANSION_DEPTH: u8 = 10;

/// The version prefix every SPF record starts with. RFC 7208 §4.5. `[RFC]`
pub const SPF_VERSION_PREFIX: &str = "v=spf1";

// ── Parsed record ───────────────────────────────────────────────────────────

/// The qualifier on a mechanism. RFC 7208 §4.6.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Qualifier {
    /// `+` — the default. The host is authorised.
    Pass,
    /// `-` — the host is not authorised, and the domain says so definitively.
    Fail,
    /// `~` — not authorised, but the domain is not yet confident enough to say
    /// so definitively.
    SoftFail,
    /// `?` — no assertion either way.
    Neutral,
}

impl Qualifier {
    /// The character as published.
    #[must_use]
    pub const fn as_char(self) -> char {
        match self {
            Self::Pass => '+',
            Self::Fail => '-',
            Self::SoftFail => '~',
            Self::Neutral => '?',
        }
    }

    const fn from_char(c: char) -> Option<Self> {
        match c {
            '+' => Some(Self::Pass),
            '-' => Some(Self::Fail),
            '~' => Some(Self::SoftFail),
            '?' => Some(Self::Neutral),
            _ => None,
        }
    }
}

impl fmt::Display for Qualifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char(self.as_char())
    }
}

use core::fmt::Write as _;

/// A `domain-spec`: a target name that may contain macros (RFC 7208 §7).
///
/// The macro flag is load-bearing for the checker. `exists:%{i}.spam.example`
/// resolves to a different name for every connecting IP, so its subtree cannot
/// be expanded statically — the term still costs 1, but anything below it is
/// unknown, and the report says so rather than quietly reporting a total that
/// is only a floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    /// The specification exactly as published.
    pub raw: String,
    /// The macro letters found, in order of appearance, lowercased.
    pub macros: Vec<char>,
}

impl DomainSpec {
    /// Parse and validate macro syntax. RFC 7208 §7.1.
    ///
    /// A `%` that is not part of `%{…}`, `%%`, `%_` or `%-` is a syntax error,
    /// and a syntax error anywhere in the record is a `permerror`.
    pub fn parse(raw: &str) -> Result<Self, SpfPermError> {
        let mut macros = Vec::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '%' {
                continue;
            }
            match chars.next() {
                Some('%' | '_' | '-') => {}
                Some('{') => {
                    let letter = chars.next().ok_or_else(|| {
                        SpfPermError::new(
                            PermErrorKind::MacroSyntax,
                            format!("unterminated macro in `{raw}`"),
                        )
                    })?;
                    if !MACRO_LETTERS.contains(letter.to_ascii_lowercase()) {
                        return Err(SpfPermError::new(
                            PermErrorKind::MacroSyntax,
                            format!("`%{{{letter}` is not a macro letter defined by RFC 7208 §7.2"),
                        ));
                    }
                    macros.push(letter.to_ascii_lowercase());
                    let mut closed = false;
                    for c in chars.by_ref() {
                        if c == '}' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(SpfPermError::new(
                            PermErrorKind::MacroSyntax,
                            format!("unterminated macro in `{raw}`"),
                        ));
                    }
                }
                other => {
                    return Err(SpfPermError::new(
                        PermErrorKind::MacroSyntax,
                        format!(
                            "`%{}` is not a valid macro escape in `{raw}`",
                            other.map(String::from).unwrap_or_default()
                        ),
                    ));
                }
            }
        }
        Ok(Self {
            raw: raw.to_owned(),
            macros,
        })
    }

    /// Does this name depend on the message being evaluated?
    #[must_use]
    pub fn is_macro_expanded(&self) -> bool {
        !self.macros.is_empty()
    }
}

/// The macro letters RFC 7208 §7.2 defines.
const MACRO_LETTERS: &str = "slodiphcrtv";

impl fmt::Display for DomainSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// One SPF mechanism. RFC 7208 §5.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mechanism {
    /// `all` — matches everything. Costs no lookup.
    All,
    /// `include:<domain>` — evaluates another domain's record. Costs one term.
    Include(DomainSpec),
    /// `a[:<domain>][/len]` — costs one term.
    A {
        /// The target, or `None` for the current domain.
        domain: Option<DomainSpec>,
        /// IPv4 prefix length, `a:example.com/24`.
        prefix4: Option<u8>,
        /// IPv6 prefix length, `a:example.com//64`.
        prefix6: Option<u8>,
    },
    /// `mx[:<domain>][/len]` — costs one term plus up to ten address lookups.
    Mx {
        /// The target, or `None` for the current domain.
        domain: Option<DomainSpec>,
        /// IPv4 prefix length.
        prefix4: Option<u8>,
        /// IPv6 prefix length.
        prefix6: Option<u8>,
    },
    /// `ptr[:<domain>]` — costs one term. RFC 7208 §5.5 says SHOULD NOT publish.
    Ptr(Option<DomainSpec>),
    /// `ip4:<addr>[/len]` — costs nothing.
    Ip4 {
        /// The address as published.
        address: String,
        /// The prefix length, defaulting to 32.
        prefix: u8,
    },
    /// `ip6:<addr>[/len]` — costs nothing.
    Ip6 {
        /// The address as published.
        address: String,
        /// The prefix length, defaulting to 128.
        prefix: u8,
    },
    /// `exists:<domain>` — costs one term.
    Exists(DomainSpec),
}

impl Mechanism {
    /// The mechanism keyword.
    #[must_use]
    pub const fn keyword(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Include(_) => "include",
            Self::A { .. } => "a",
            Self::Mx { .. } => "mx",
            Self::Ptr(_) => "ptr",
            Self::Ip4 { .. } => "ip4",
            Self::Ip6 { .. } => "ip6",
            Self::Exists(_) => "exists",
        }
    }

    /// Does evaluating this mechanism charge the DNS-term budget?
    #[must_use]
    pub const fn costs_a_lookup(&self) -> bool {
        matches!(
            self,
            Self::Include(_) | Self::A { .. } | Self::Mx { .. } | Self::Ptr(_) | Self::Exists(_)
        )
    }
}

/// A modifier. RFC 7208 §6.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Modifier {
    /// `redirect=<domain>` — costs one term, and is ignored when the record
    /// also contains an `all` mechanism (RFC 7208 §6.1).
    Redirect(DomainSpec),
    /// `exp=<domain>` — fetched only to explain a failure, and explicitly
    /// excluded from the lookup limit by §4.6.4.
    Exp(DomainSpec),
    /// Any other `name=value`. RFC 7208 §6 requires unknown modifiers to be
    /// ignored rather than treated as an error.
    Unknown {
        /// The modifier name as published.
        name: String,
        /// Its value, unparsed.
        value: String,
    },
}

/// One term of a record: a mechanism with its qualifier, or a modifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// A qualified mechanism, called a "directive" by RFC 7208 §4.6.1.
    Directive {
        /// The qualifier, defaulting to `+`.
        qualifier: Qualifier,
        /// The mechanism.
        mechanism: Mechanism,
    },
    /// A modifier.
    Modifier(Modifier),
}

impl Term {
    /// The mechanism, when this term is a directive.
    #[must_use]
    pub const fn mechanism(&self) -> Option<&Mechanism> {
        match self {
            Self::Directive { mechanism, .. } => Some(mechanism),
            Self::Modifier(_) => None,
        }
    }
}

/// A parsed SPF record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfRecord {
    /// The record exactly as published, with character-strings already joined.
    pub raw: String,
    /// Its terms, in order.
    pub terms: Vec<Term>,
}

impl SpfRecord {
    /// Parse a record. The `v=spf1` prefix is required, case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, SpfPermError> {
        let trimmed = raw.trim();
        let rest = strip_version_prefix(trimmed).ok_or_else(|| {
            SpfPermError::new(
                PermErrorKind::NotAnSpfRecord,
                "record does not begin with `v=spf1`",
            )
        })?;

        let mut terms = Vec::new();
        let mut seen_redirect = false;
        let mut seen_exp = false;
        for token in rest.split_whitespace() {
            let term = parse_term(token)?;
            if let Term::Modifier(modifier) = &term {
                let duplicate = match modifier {
                    Modifier::Redirect(_) => core::mem::replace(&mut seen_redirect, true),
                    Modifier::Exp(_) => core::mem::replace(&mut seen_exp, true),
                    Modifier::Unknown { .. } => false,
                };
                if duplicate {
                    return Err(SpfPermError::new(
                        PermErrorKind::Syntax,
                        format!("`{token}` appears twice; RFC 7208 §6 permits one of each"),
                    ));
                }
            }
            terms.push(term);
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            terms,
        })
    }

    /// The qualifier on the `all` mechanism, when the record has one.
    #[must_use]
    pub fn all_qualifier(&self) -> Option<Qualifier> {
        self.terms.iter().find_map(|term| match term {
            Term::Directive {
                qualifier,
                mechanism: Mechanism::All,
            } => Some(*qualifier),
            _ => None,
        })
    }

    /// The `redirect=` target, if one is present **and** in force.
    ///
    /// RFC 7208 §6.1: a `redirect` modifier is ignored when the record also
    /// contains an `all` mechanism, because `all` always matches first. A
    /// checker that charges the lookup anyway over-reports the cost of every
    /// record that carries both.
    #[must_use]
    pub fn effective_redirect(&self) -> Option<&DomainSpec> {
        if self.all_qualifier().is_some() {
            return None;
        }
        self.terms.iter().find_map(|term| match term {
            Term::Modifier(Modifier::Redirect(spec)) => Some(spec),
            _ => None,
        })
    }

    /// Static findings: the ones visible from the record text alone, with no
    /// DNS at all.
    #[must_use]
    pub fn static_findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();

        if self.all_qualifier() == Some(Qualifier::Pass) {
            findings.push(
                Finding::detailed(
                    FindingCode::SpfPlusAll,
                    "the record ends with `+all`, which authorises every host on the internet",
                )
                .with_evidence(self.raw.clone()),
            );
        }

        if self
            .terms
            .iter()
            .any(|term| matches!(term.mechanism(), Some(Mechanism::Ptr(_))))
        {
            findings.push(
                Finding::detailed(
                    FindingCode::SpfPtrMechanism,
                    "RFC 7208 §5.5 says `ptr` SHOULD NOT be published",
                )
                .with_evidence(self.raw.clone()),
            );
        }

        if self.raw.len() > RECOMMENDED_MAX_RECORD_OCTETS {
            findings.push(
                Finding::detailed(
                    FindingCode::SpfRecordTooLong,
                    format!(
                        "the record is {} octets; RFC 7208 §3.4 recommends staying under \
                         {RECOMMENDED_MAX_RECORD_OCTETS} so the answer fits one UDP packet",
                        self.raw.len()
                    ),
                )
                .with_evidence(self.raw.clone()),
            );
        }

        findings
    }
}

fn strip_version_prefix(text: &str) -> Option<&str> {
    let head = text.get(..SPF_VERSION_PREFIX.len())?;
    if !head.eq_ignore_ascii_case(SPF_VERSION_PREFIX) {
        return None;
    }
    let rest = text.get(SPF_VERSION_PREFIX.len()..)?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest)
    } else {
        None
    }
}

fn parse_term(token: &str) -> Result<Term, SpfPermError> {
    // A modifier is `name=value` where `name` is alphanumeric and the `=` comes
    // before any `:` — `include:a=b` is a mechanism, `redirect=a` is not.
    if let Some((name, value)) = token.split_once('=') {
        let is_modifier_name = !name.is_empty()
            && !name.contains(':')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
            && name.starts_with(|c: char| c.is_ascii_alphabetic());
        if is_modifier_name {
            return Ok(Term::Modifier(match name.to_ascii_lowercase().as_str() {
                "redirect" => Modifier::Redirect(DomainSpec::parse(value)?),
                "exp" => Modifier::Exp(DomainSpec::parse(value)?),
                _ => Modifier::Unknown {
                    name: name.to_owned(),
                    value: value.to_owned(),
                },
            }));
        }
    }

    let mut rest = token;
    let mut qualifier = Qualifier::Pass;
    if let Some(first) = token.chars().next()
        && let Some(explicit) = Qualifier::from_char(first)
    {
        qualifier = explicit;
        rest = token.get(first.len_utf8()..).unwrap_or_default();
    }

    let (keyword, argument) = match rest.split_once(':') {
        Some((keyword, argument)) => (keyword, Some(argument)),
        None => (rest, None),
    };
    // `a/24` and `mx//64` carry a prefix without a colon.
    let (keyword, mut argument, dual) = match keyword.split_once('/') {
        Some((keyword, prefix)) if argument.is_none() => (keyword, None, Some(prefix.to_owned())),
        _ => (keyword, argument, None),
    };

    let mut prefix = dual;
    if let Some(arg) = argument
        && let Some((head, tail)) = arg.split_once('/')
    {
        argument = Some(head);
        prefix = Some(tail.to_owned());
    }

    // The two halves of `a:example.com/24//64`. Their permitted maxima depend
    // on the mechanism — `ip6:2001:db8::/32` is a perfectly ordinary record and
    // a parser that caps every prefix at 32 rejects most of Google's SPF tree.
    let (raw4, raw6) = match prefix.as_deref() {
        None => (None, None),
        Some(prefix) => match prefix.split_once('/') {
            // `a:example.com/24//64` leaves `/64` in the second half.
            Some((v4, v6)) => (non_empty(v4), non_empty(v6.strip_prefix('/').unwrap_or(v6))),
            None => (non_empty(prefix), None),
        },
    };

    let mechanism = match keyword.to_ascii_lowercase().as_str() {
        "all" => {
            if argument.is_some() || raw4.is_some() || raw6.is_some() {
                return Err(SpfPermError::new(
                    PermErrorKind::Syntax,
                    format!("`{token}`: the `all` mechanism takes no argument"),
                ));
            }
            Mechanism::All
        }
        "include" => Mechanism::Include(required_domain(argument, token)?),
        "exists" => Mechanism::Exists(required_domain(argument, token)?),
        "a" => Mechanism::A {
            domain: optional_domain(argument)?,
            prefix4: parse_prefix(raw4, 32, token)?,
            prefix6: parse_prefix(raw6, 128, token)?,
        },
        "mx" => Mechanism::Mx {
            domain: optional_domain(argument)?,
            prefix4: parse_prefix(raw4, 32, token)?,
            prefix6: parse_prefix(raw6, 128, token)?,
        },
        "ptr" => Mechanism::Ptr(optional_domain(argument)?),
        "ip4" => Mechanism::Ip4 {
            address: required_raw(argument, token)?,
            prefix: parse_prefix(raw4, 32, token)?.unwrap_or(32),
        },
        "ip6" => Mechanism::Ip6 {
            address: required_raw(argument, token)?,
            // An `ip6:` prefix is written with one slash, so it arrives in the
            // first half; 128 is its maximum, not 32.
            prefix: parse_prefix(raw4, 128, token)?.unwrap_or(128),
        },
        other => {
            return Err(SpfPermError::new(
                PermErrorKind::UnknownMechanism,
                format!("`{other}` is not an SPF mechanism (from term `{token}`)"),
            ));
        }
    };

    Ok(Term::Directive {
        qualifier,
        mechanism,
    })
}

fn non_empty(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

fn parse_prefix(text: Option<&str>, max: u8, token: &str) -> Result<Option<u8>, SpfPermError> {
    let Some(text) = text else {
        return Ok(None);
    };
    let value: u8 = text.parse().map_err(|_| {
        SpfPermError::new(
            PermErrorKind::Syntax,
            format!("`{token}`: `{text}` is not a CIDR prefix length"),
        )
    })?;
    if value > max {
        return Err(SpfPermError::new(
            PermErrorKind::Syntax,
            format!("`{token}`: prefix length {value} exceeds {max}"),
        ));
    }
    Ok(Some(value))
}

fn required_domain(argument: Option<&str>, token: &str) -> Result<DomainSpec, SpfPermError> {
    match argument {
        Some(value) if !value.is_empty() => DomainSpec::parse(value),
        _ => Err(SpfPermError::new(
            PermErrorKind::Syntax,
            format!("`{token}` requires a domain argument"),
        )),
    }
}

fn optional_domain(argument: Option<&str>) -> Result<Option<DomainSpec>, SpfPermError> {
    match argument {
        Some(value) if !value.is_empty() => DomainSpec::parse(value).map(Some),
        _ => Ok(None),
    }
}

fn required_raw(argument: Option<&str>, token: &str) -> Result<String, SpfPermError> {
    match argument {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        _ => Err(SpfPermError::new(
            PermErrorKind::Syntax,
            format!("`{token}` requires an address argument"),
        )),
    }
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Why an evaluation is a `permerror`.
///
/// Each maps to the finding code the UI renders, so the caller never has to
/// re-derive "which of the SPF failures was this".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PermErrorKind {
    /// The text does not start with `v=spf1`.
    NotAnSpfRecord,
    /// Two or more `v=spf1` records exist at the name. RFC 7208 §4.5.
    MultipleRecords,
    /// A term did not parse. RFC 7208 §7.1.
    Syntax,
    /// A mechanism keyword we do not recognise; §4.6.1 makes this fatal.
    UnknownMechanism,
    /// A macro was malformed. RFC 7208 §7.1.
    MacroSyntax,
    /// More than [`MAX_DNS_TERMS`] DNS-querying terms.
    LookupLimitExceeded,
    /// More than [`MAX_VOID_LOOKUPS`] void lookups.
    VoidLimitExceeded,
    /// An `mx` or `ptr` term evaluated more than
    /// [`MAX_ADDRESS_LOOKUPS_PER_TERM`] address records.
    AddressLimitExceeded,
    /// An `include:` or `redirect=` chain returned to a name already on the
    /// stack, so evaluation would not terminate.
    IncludeLoop,
    /// Nesting deeper than [`MAX_EXPANSION_DEPTH`].
    RecursionDepth,
    /// An `include:` target published no SPF record at all. RFC 7208 §5.2 makes
    /// that a `permerror` for the *including* record, which is different from
    /// the target domain simply having no SPF.
    IncludeTargetHasNoRecord,
}

impl PermErrorKind {
    /// The finding code this renders as.
    #[must_use]
    pub const fn finding_code(self) -> FindingCode {
        match self {
            Self::LookupLimitExceeded => FindingCode::SpfLookupLimitExceeded,
            Self::VoidLimitExceeded => FindingCode::SpfVoidLimitExceeded,
            Self::MultipleRecords => FindingCode::SpfMultipleRecords,
            _ => FindingCode::SpfPermerror,
        }
    }
}

/// A `permerror`, with the detail an operator needs to fix it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("SPF permerror: {detail}")]
pub struct SpfPermError {
    /// Which failure this is.
    pub kind: PermErrorKind,
    /// What exactly went wrong, naming the offending term.
    pub detail: String,
}

impl SpfPermError {
    /// Build one.
    #[must_use]
    pub fn new(kind: PermErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// Render as a finding.
    #[must_use]
    pub fn to_finding(&self) -> Finding {
        Finding::detailed(self.kind.finding_code(), self.detail.clone())
    }
}

// ── Record selection ────────────────────────────────────────────────────────

/// What a TXT query for SPF found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordSelection<'a> {
    /// Exactly one `v=spf1` record.
    One(&'a str),
    /// No `v=spf1` record among the TXT values.
    None,
    /// More than one. RFC 7208 §4.5 makes this a `permerror`.
    Several(usize),
}

/// Pick the SPF record out of a name's TXT values.
///
/// Apex TXT records are a junk drawer — site verification, tenant proofs, and
/// half a dozen other things — so filtering on the `v=spf1` prefix rather than
/// taking the first value is not an optimisation, it is the definition.
#[must_use]
pub fn select_record(values: &[String]) -> RecordSelection<'_> {
    let mut matches = values
        .iter()
        .filter(|value| strip_version_prefix(value.trim()).is_some());
    match (matches.next(), matches.count()) {
        (None, _) => RecordSelection::None,
        (Some(one), 0) => RecordSelection::One(one.as_str()),
        (Some(_), rest) => RecordSelection::Several(rest + 1),
    }
}

// ── The expansion state machine ─────────────────────────────────────────────

/// What kind of DNS query the expansion needs next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    /// TXT, to fetch the SPF record of an `include:`/`redirect=` target.
    Txt,
    /// A/AAAA, for an `a` or `exists` term.
    Address,
    /// MX, for an `mx` term.
    Mx,
    /// PTR, for a `ptr` term.
    Ptr,
}

/// One name the caller must resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfQuery {
    /// The name to query.
    pub name: String,
    /// Which record type.
    pub kind: QueryKind,
    /// The domain whose record produced this query, for the UI's tree.
    pub parent_domain: String,
}

/// The caller's answer to an [`SpfQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpfAnswer {
    /// Records found. For [`QueryKind::Txt`] these are the TXT strings, already
    /// rejoined; for the others, the count is what matters.
    Found(Vec<String>),
    /// NXDOMAIN or an empty answer — a **void lookup**, and RFC 7208 §4.6.4
    /// permits only [`MAX_VOID_LOOKUPS`] of them.
    Void,
    /// The caller did not perform this lookup.
    ///
    /// The term is still charged against the DNS-term budget, because a
    /// receiver evaluating for real will spend it. Nothing is charged against
    /// the void budget, because we do not know. Used by the shallow audit,
    /// which expands `include:` trees but does not resolve every `a`/`mx`.
    NotChecked,
    /// SERVFAIL or a timeout. RFC 7208 §4.6.4 makes this a `temperror`, not a
    /// `permerror`: the record may be perfectly fine and the resolver unwell.
    Transient(String),
}

/// One node of the expansion tree, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfNode {
    /// Index of the node whose record contained this term, if any.
    pub parent: Option<usize>,
    /// The domain whose record contained this term.
    pub in_domain: String,
    /// The term as published, e.g. `include:_spf.google.com`.
    pub term: String,
    /// The name this term queries, after macro expansion is *not* applied.
    pub target: String,
    /// The DNS terms this one node charges: always 1 for a costing term.
    pub cost: u8,
    /// Whether the target contains macros, so its subtree is unknowable here.
    pub macro_dependent: bool,
    /// Whether the lookup was void.
    pub void: bool,
}

/// The finished accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfReport {
    /// The domain the evaluation started at.
    pub domain: String,
    /// The top-level record.
    pub record: SpfRecord,
    /// DNS-querying terms charged. Never above [`MAX_DNS_TERMS`], because
    /// exceeding it is a `permerror` rather than a bigger number.
    pub terms_used: u8,
    /// Void lookups charged.
    pub void_lookups: u8,
    /// The expansion tree, in discovery order. Node 0 is the first costing term
    /// of the top-level record.
    pub tree: Vec<SpfNode>,
    /// True when any target contained a macro, so `terms_used` is a floor for
    /// the subtree below it rather than an exact total.
    pub macro_dependent: bool,
    /// Transient resolver failures encountered, verbatim. A report carrying
    /// these is incomplete, not failing (§1.1: never report SERVFAIL as
    /// "failing").
    pub transient_errors: Vec<String>,
    /// Everything worth telling the operator.
    pub findings: Vec<Finding>,
}

impl SpfReport {
    /// DNS terms still available before the record becomes a `permerror`.
    #[must_use]
    pub fn headroom(&self) -> u8 {
        MAX_DNS_TERMS.saturating_sub(self.terms_used)
    }

    /// Top-level `include:` targets with the total cost of their subtree,
    /// most expensive first.
    ///
    /// This is the affordance the whole expansion exists for: "`_spf.google.com`
    /// costs you 4 of your 10" is actionable, and "SPF: fail" is not.
    #[must_use]
    pub fn includes_by_cost(&self) -> Vec<(String, u8)> {
        let mut roots: Vec<(usize, String)> = self
            .tree
            .iter()
            .enumerate()
            .filter(|(_, node)| node.parent.is_none() && node.term.starts_with("include:"))
            .map(|(index, node)| (index, node.target.clone()))
            .collect();

        let mut costed: Vec<(String, u8)> = roots
            .drain(..)
            .map(|(index, target)| (target, self.subtree_cost(index)))
            .collect();
        costed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        costed
    }

    /// The cost of a node and everything beneath it.
    #[must_use]
    pub fn subtree_cost(&self, index: usize) -> u8 {
        let Some(node) = self.tree.get(index) else {
            return 0;
        };
        let mut total = node.cost;
        for (child_index, child) in self.tree.iter().enumerate() {
            if child.parent == Some(index) {
                total = total.saturating_add(self.subtree_cost(child_index));
            }
        }
        total
    }

    /// Is the domain's SPF usable as it stands?
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self
            .findings
            .iter()
            .any(|finding| finding.severity >= crate::deliverability::findings::Severity::Warn)
    }
}

#[derive(Debug)]
struct Frame {
    domain: String,
    record: SpfRecord,
    term_index: usize,
    parent_node: Option<usize>,
    depth: u8,
}

#[derive(Debug)]
struct Awaiting {
    query: SpfQuery,
    node: usize,
    /// Set when the answer should be parsed as an SPF record and pushed as a
    /// new frame (an `include:` or `redirect=` target).
    descend: Option<Descend>,
}

#[derive(Debug)]
struct Descend {
    domain: String,
    depth: u8,
}

/// The RFC 7208 §4.6.4 accounting machine.
///
/// Drive it with [`Self::pending`] and [`Self::answer`] until
/// [`Self::pending`] returns `None`, then call [`Self::finish`]. Or use
/// [`expand`], which does exactly that over a [`SpfZone`].
#[derive(Debug)]
pub struct SpfExpansion {
    domain: String,
    root: SpfRecord,
    frames: Vec<Frame>,
    awaiting: Option<Awaiting>,
    terms_used: u8,
    void_lookups: u8,
    tree: Vec<SpfNode>,
    visited: Vec<String>,
    macro_dependent: bool,
    transient: Vec<String>,
    failed: Option<SpfPermError>,
}

impl SpfExpansion {
    /// Start an expansion at `domain`, whose record has already been fetched
    /// and selected (see [`select_record`]).
    pub fn start(domain: impl Into<String>, record: &str) -> Result<Self, SpfPermError> {
        let domain = domain.into();
        let parsed = SpfRecord::parse(record)?;
        Ok(Self {
            frames: vec![Frame {
                domain: domain.clone(),
                record: parsed.clone(),
                term_index: 0,
                parent_node: None,
                depth: 0,
            }],
            visited: vec![normalise_domain(&domain)],
            domain,
            root: parsed,
            awaiting: None,
            terms_used: 0,
            void_lookups: 0,
            tree: Vec::new(),
            macro_dependent: false,
            transient: Vec::new(),
            failed: None,
        })
    }

    /// The next name the caller must resolve, or `None` when the walk is done.
    pub fn pending(&mut self) -> Option<SpfQuery> {
        if self.failed.is_some() {
            return None;
        }
        if self.awaiting.is_none() {
            self.advance();
        }
        self.awaiting
            .as_ref()
            .map(|awaiting| awaiting.query.clone())
    }

    /// Supply the answer to the query [`Self::pending`] returned.
    ///
    /// Answering when nothing is pending is a no-op rather than an error: a
    /// driver that loses a race and answers twice must not corrupt the budget.
    pub fn answer(&mut self, answer: SpfAnswer) {
        let Some(mut awaiting) = self.awaiting.take() else {
            return;
        };
        if self.failed.is_some() {
            return;
        }

        match answer {
            SpfAnswer::Void => {
                self.void_lookups = self.void_lookups.saturating_add(1);
                if let Some(node) = self.tree.get_mut(awaiting.node) {
                    node.void = true;
                }
                if self.void_lookups > MAX_VOID_LOOKUPS {
                    self.fail(SpfPermError::new(
                        PermErrorKind::VoidLimitExceeded,
                        format!(
                            "{} void lookups; RFC 7208 §4.6.4 permits {MAX_VOID_LOOKUPS} \
                             (the last was `{}`)",
                            self.void_lookups, awaiting.query.name
                        ),
                    ));
                }
            }
            SpfAnswer::Transient(detail) => {
                self.transient
                    .push(format!("{}: {detail}", awaiting.query.name));
            }
            SpfAnswer::NotChecked => {}
            SpfAnswer::Found(values) => match awaiting.descend.take() {
                None => {
                    // An `mx` or `ptr` term may evaluate at most ten address
                    // records; more is a permerror in its own right.
                    if matches!(awaiting.query.kind, QueryKind::Mx | QueryKind::Ptr)
                        && values.len() > MAX_ADDRESS_LOOKUPS_PER_TERM
                    {
                        self.fail(SpfPermError::new(
                            PermErrorKind::AddressLimitExceeded,
                            format!(
                                "`{}` at {} returned {} records; RFC 7208 §4.6.4 permits \
                                 {MAX_ADDRESS_LOOKUPS_PER_TERM} per term",
                                awaiting.query.kind.as_str(),
                                awaiting.query.name,
                                values.len()
                            ),
                        ));
                    }
                }
                Some(descend) => self.descend_into(&awaiting, descend, &values),
            },
        }
    }

    fn descend_into(&mut self, awaiting: &Awaiting, descend: Descend, values: &[String]) {
        match select_record(values) {
            RecordSelection::None => {
                // RFC 7208 §5.2: an `include:` whose target publishes no record
                // is a permerror for the including domain.
                self.fail(SpfPermError::new(
                    PermErrorKind::IncludeTargetHasNoRecord,
                    format!(
                        "`{}` targets {}, which publishes no v=spf1 record",
                        awaiting.query.name, descend.domain
                    ),
                ));
            }
            RecordSelection::Several(count) => {
                self.fail(SpfPermError::new(
                    PermErrorKind::MultipleRecords,
                    format!("{} publishes {count} v=spf1 records", descend.domain),
                ));
            }
            RecordSelection::One(record) => match SpfRecord::parse(record) {
                Err(error) => self.fail(SpfPermError::new(
                    error.kind,
                    format!("in {}'s record: {}", descend.domain, error.detail),
                )),
                Ok(parsed) => {
                    self.visited.push(normalise_domain(&descend.domain));
                    self.frames.push(Frame {
                        domain: descend.domain,
                        record: parsed,
                        term_index: 0,
                        parent_node: Some(awaiting.node),
                        depth: descend.depth,
                    });
                }
            },
        }
    }

    /// Walk terms until a query is needed or the stack empties.
    fn advance(&mut self) {
        while self.failed.is_none() && self.awaiting.is_none() {
            let Some(frame) = self.frames.last_mut() else {
                return;
            };
            let Some(term) = frame.record.terms.get(frame.term_index).cloned() else {
                // Terms exhausted. A `redirect=` in force is evaluated after
                // every mechanism has failed to match, so it is charged here.
                let Some(frame) = self.frames.pop() else {
                    return;
                };
                if let Some(target) = frame.record.effective_redirect().cloned() {
                    self.charge_descending_term(
                        &frame,
                        &format!("redirect={}", target.raw),
                        &target,
                        frame.depth,
                    );
                }
                continue;
            };
            frame.term_index = frame.term_index.saturating_add(1);
            let frame_domain = frame.domain.clone();
            let frame_depth = frame.depth;
            let frame_parent = frame.parent_node;

            let Some(mechanism) = term.mechanism() else {
                continue; // modifiers are charged at frame exit or not at all
            };
            if !mechanism.costs_a_lookup() {
                continue;
            }

            let frame_view = FrameView {
                domain: frame_domain,
                parent_node: frame_parent,
            };
            match mechanism {
                Mechanism::Include(target) => {
                    let term_text = format!("include:{}", target.raw);
                    self.charge_descending_term_view(&frame_view, &term_text, target, frame_depth);
                }
                Mechanism::A { domain, .. } => {
                    let target = domain.clone();
                    self.charge_simple_term(&frame_view, "a", target.as_ref(), QueryKind::Address);
                }
                Mechanism::Mx { domain, .. } => {
                    let target = domain.clone();
                    self.charge_simple_term(&frame_view, "mx", target.as_ref(), QueryKind::Mx);
                }
                Mechanism::Ptr(domain) => {
                    let target = domain.clone();
                    self.charge_simple_term(&frame_view, "ptr", target.as_ref(), QueryKind::Ptr);
                }
                Mechanism::Exists(target) => {
                    let spec = target.clone();
                    self.charge_simple_term(&frame_view, "exists", Some(&spec), QueryKind::Address);
                }
                Mechanism::All | Mechanism::Ip4 { .. } | Mechanism::Ip6 { .. } => {}
            }
        }
    }

    fn charge_descending_term(
        &mut self,
        frame: &Frame,
        term_text: &str,
        target: &DomainSpec,
        depth: u8,
    ) {
        let view = FrameView {
            domain: frame.domain.clone(),
            parent_node: frame.parent_node,
        };
        self.charge_descending_term_view(&view, term_text, target, depth);
    }

    fn charge_descending_term_view(
        &mut self,
        frame: &FrameView,
        term_text: &str,
        target: &DomainSpec,
        depth: u8,
    ) {
        let Some(node) = self.charge(frame, term_text, target) else {
            return;
        };

        if target.is_macro_expanded() {
            // The name depends on the message, so there is nothing to fetch and
            // nothing below it we can count. The term itself is still charged.
            return;
        }
        if depth.saturating_add(1) > MAX_EXPANSION_DEPTH {
            self.fail(SpfPermError::new(
                PermErrorKind::RecursionDepth,
                format!(
                    "nesting deeper than {MAX_EXPANSION_DEPTH} at `{}`",
                    target.raw
                ),
            ));
            return;
        }
        if self.visited.contains(&normalise_domain(&target.raw)) {
            self.fail(SpfPermError::new(
                PermErrorKind::IncludeLoop,
                format!(
                    "`{}` re-enters a domain already being evaluated",
                    target.raw
                ),
            ));
            return;
        }

        self.awaiting = Some(Awaiting {
            query: SpfQuery {
                name: target.raw.clone(),
                kind: QueryKind::Txt,
                parent_domain: frame.domain.clone(),
            },
            node,
            descend: Some(Descend {
                domain: target.raw.clone(),
                depth: depth.saturating_add(1),
            }),
        });
    }

    fn charge_simple_term(
        &mut self,
        frame: &FrameView,
        keyword: &str,
        target: Option<&DomainSpec>,
        kind: QueryKind,
    ) {
        let name = target.map_or_else(|| frame.domain.clone(), |spec| spec.raw.clone());
        let term_text = match target {
            Some(spec) => format!("{keyword}:{}", spec.raw),
            None => keyword.to_owned(),
        };
        let spec = DomainSpec {
            raw: name.clone(),
            macros: target.map(|spec| spec.macros.clone()).unwrap_or_default(),
        };
        let Some(node) = self.charge(frame, &term_text, &spec) else {
            return;
        };
        if spec.is_macro_expanded() {
            return;
        }
        self.awaiting = Some(Awaiting {
            query: SpfQuery {
                name,
                kind,
                parent_domain: frame.domain.clone(),
            },
            node,
            descend: None,
        });
    }

    /// Charge one DNS term, record the tree node, and fail on overrun.
    fn charge(&mut self, frame: &FrameView, term_text: &str, target: &DomainSpec) -> Option<usize> {
        self.terms_used = self.terms_used.saturating_add(1);
        if target.is_macro_expanded() {
            self.macro_dependent = true;
        }
        self.tree.push(SpfNode {
            parent: frame.parent_node,
            in_domain: frame.domain.clone(),
            term: term_text.to_owned(),
            target: target.raw.clone(),
            cost: 1,
            macro_dependent: target.is_macro_expanded(),
            void: false,
        });
        let node = self.tree.len().saturating_sub(1);

        if self.terms_used > MAX_DNS_TERMS {
            self.fail(SpfPermError::new(
                PermErrorKind::LookupLimitExceeded,
                format!(
                    "`{term_text}` in {} is DNS-querying term {}; RFC 7208 §4.6.4 permits \
                     {MAX_DNS_TERMS}",
                    frame.domain, self.terms_used
                ),
            ));
            return None;
        }
        Some(node)
    }

    fn fail(&mut self, error: SpfPermError) {
        if self.failed.is_none() {
            self.failed = Some(error);
        }
        self.awaiting = None;
        self.frames.clear();
    }

    /// Finish, producing either the report or the `permerror`.
    ///
    /// Calling this while [`Self::pending`] still returns a query produces a
    /// report of the walk so far; the term count is then a floor.
    pub fn finish(mut self) -> Result<SpfReport, SpfPermError> {
        if self.awaiting.is_none() {
            self.advance();
        }
        if let Some(error) = self.failed {
            return Err(error);
        }

        let mut findings = self.root.static_findings();
        if self.terms_used >= LOOKUP_WARN_THRESHOLD {
            findings.push(Finding::detailed(
                FindingCode::SpfLookupLimitNear,
                format!(
                    "{} of {MAX_DNS_TERMS} DNS-term lookups are used; \
                     {} remain before SPF becomes a permerror",
                    self.terms_used,
                    MAX_DNS_TERMS.saturating_sub(self.terms_used)
                ),
            ));
        }
        if findings.is_empty() {
            findings.push(
                Finding::detailed(
                    FindingCode::SpfPass,
                    format!(
                        "{} of {MAX_DNS_TERMS} DNS-term lookups used, {} void of \
                         {MAX_VOID_LOOKUPS} permitted",
                        self.terms_used, self.void_lookups
                    ),
                )
                .with_evidence(self.root.raw.clone())
                .with_remediation(Remediation::txt(
                    self.domain.clone(),
                    self.root.raw.clone(),
                    "The SPF record as currently published.",
                )),
            );
        }

        Ok(SpfReport {
            domain: self.domain,
            record: self.root,
            terms_used: self.terms_used,
            void_lookups: self.void_lookups,
            tree: self.tree,
            macro_dependent: self.macro_dependent,
            transient_errors: self.transient,
            findings,
        })
    }
}

/// A frame's identity, copied out so the borrow on `self.frames` ends before
/// the mutation of `self.tree` begins.
#[derive(Debug)]
struct FrameView {
    domain: String,
    parent_node: Option<usize>,
}

impl QueryKind {
    /// The keyword this query serves, for error text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txt => "include",
            Self::Address => "a",
            Self::Mx => "mx",
            Self::Ptr => "ptr",
        }
    }
}

fn normalise_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

// ── Synchronous driver ──────────────────────────────────────────────────────

/// A source of DNS answers, for callers that can resolve synchronously.
///
/// `tp-mail` drives [`SpfExpansion`] directly from its async resolver and does
/// not implement this; it exists so tests and CLI tooling can expand a record
/// in one line.
pub trait SpfZone {
    /// Answer one query.
    fn lookup(&self, query: &SpfQuery) -> SpfAnswer;
}

/// Expand a record to completion against a synchronous zone.
pub fn expand(domain: &str, record: &str, zone: &impl SpfZone) -> Result<SpfReport, SpfPermError> {
    let mut expansion = SpfExpansion::start(domain, record)?;
    // The term budget bounds the real work; this bounds a buggy driver.
    let mut guard = 0_u32;
    while let Some(query) = expansion.pending() {
        expansion.answer(zone.lookup(&query));
        guard = guard.saturating_add(1);
        if guard > 1_000 {
            break;
        }
    }
    expansion.finish()
}

/// A zone backed by a fixed table, for tests and for the CLI's `--offline` mode.
#[derive(Debug, Default, Clone)]
pub struct StaticZone {
    /// `name` → the records that name returns. A name absent from the map is a
    /// void lookup, which is exactly the behaviour a checker must model.
    entries: Vec<(String, Vec<String>)>,
}

impl StaticZone {
    /// An empty zone: every lookup is void.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a name with its records.
    #[must_use]
    pub fn with(mut self, name: &str, records: &[&str]) -> Self {
        self.entries.push((
            normalise_domain(name),
            records.iter().map(|record| (*record).to_owned()).collect(),
        ));
        self
    }
}

impl SpfZone for StaticZone {
    fn lookup(&self, query: &SpfQuery) -> SpfAnswer {
        let name = normalise_domain(&query.name);
        match self
            .entries
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, records)| records.clone())
        {
            Some(records) if records.is_empty() => SpfAnswer::Void,
            Some(records) => SpfAnswer::Found(records),
            None => SpfAnswer::Void,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn google_like_zone() -> StaticZone {
        // The real shape: _spf.google.com is one include that costs four more.
        StaticZone::new()
            .with(
                "_spf.google.com",
                &["v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all"],
            )
            .with("_netblocks.google.com", &["v=spf1 ip4:35.190.247.0/24 ~all"])
            .with("_netblocks2.google.com", &["v=spf1 ip6:2001:4860:4000::/36 ~all"])
            .with("_netblocks3.google.com", &["v=spf1 ip4:172.217.0.0/19 ~all"])
            .with("sendgrid.net", &["v=spf1 ip4:167.89.0.0/17 ~all"])
            .with("example.com", &["v=spf1 ip4:198.51.100.7 ~all"])
    }

    // ── Parsing ─────────────────────────────────────────────────────────────

    #[test]
    fn parses_a_typical_record() {
        let record =
            SpfRecord::parse("v=spf1 include:_spf.google.com include:sendgrid.net -all").unwrap();
        assert_eq!(record.terms.len(), 3);
        assert_eq!(record.all_qualifier(), Some(Qualifier::Fail));
        assert!(record.static_findings().is_empty());
    }

    #[test]
    fn version_prefix_is_case_insensitive_and_must_be_a_whole_token() {
        assert!(SpfRecord::parse("V=SPF1 -all").is_ok());
        assert_eq!(
            SpfRecord::parse("v=spf10 -all").unwrap_err().kind,
            PermErrorKind::NotAnSpfRecord
        );
        assert_eq!(
            SpfRecord::parse("spf1 -all").unwrap_err().kind,
            PermErrorKind::NotAnSpfRecord
        );
    }

    #[test]
    fn qualifiers_default_to_pass() {
        let record = SpfRecord::parse("v=spf1 +ip4:1.2.3.4 ~ip4:5.6.7.8 ?a -all").unwrap();
        let quals: Vec<Qualifier> = record
            .terms
            .iter()
            .filter_map(|term| match term {
                Term::Directive { qualifier, .. } => Some(*qualifier),
                Term::Modifier(_) => None,
            })
            .collect();
        assert_eq!(
            quals,
            vec![
                Qualifier::Pass,
                Qualifier::SoftFail,
                Qualifier::Neutral,
                Qualifier::Fail
            ]
        );

        let implicit = SpfRecord::parse("v=spf1 ip4:1.2.3.4 all").unwrap();
        assert_eq!(implicit.all_qualifier(), Some(Qualifier::Pass));
    }

    #[test]
    fn table_of_real_records() {
        // (record, parses, expected term count)
        let cases: &[(&str, bool, usize)] = &[
            ("v=spf1 -all", true, 1),
            ("v=spf1 a mx -all", true, 3),
            ("v=spf1 a:mail.example.com/24 -all", true, 2),
            ("v=spf1 mx//64 -all", true, 2),
            ("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all", true, 3),
            // Regression: an IPv6 prefix may be up to 128. Google's own
            // `_netblocks2.google.com` publishes /36 and a parser that caps
            // every prefix at 32 rejects most of the Google SPF tree.
            ("v=spf1 ip6:2001:4860:4000::/36 ~all", true, 2),
            ("v=spf1 a:mail.example.com/24//64 -all", true, 2),
            ("v=spf1 ip6:2001:db8::/129", false, 0),
            ("v=spf1 exists:%{i}._spf.example.com -all", true, 2),
            ("v=spf1 redirect=_spf.example.com", true, 1),
            ("v=spf1 include:a.example exp=why.example -all", true, 3),
            ("v=spf1 ptr:example.com -all", true, 2),
            ("v=spf1 unknown_modifier=value -all", true, 2),
            // failures
            ("v=spf1 include: -all", false, 0),
            ("v=spf1 frobnicate:example.com", false, 0),
            ("v=spf1 all:example.com", false, 0),
            ("v=spf1 a:example.com/99", false, 0),
            ("v=spf1 exists:%{q}.example.com", false, 0),
            ("v=spf1 exists:%z.example.com", false, 0),
            ("v=spf1 redirect=a.example redirect=b.example", false, 0),
        ];
        for (record, should_parse, terms) in cases {
            let parsed = SpfRecord::parse(record);
            assert_eq!(
                parsed.is_ok(),
                *should_parse,
                "`{record}` parsed as {parsed:?}"
            );
            if let Ok(parsed) = parsed {
                assert_eq!(parsed.terms.len(), *terms, "`{record}`");
            }
        }
    }

    #[test]
    fn macros_are_detected_and_validated() {
        let record = SpfRecord::parse("v=spf1 exists:%{ir}.%{v}._spf.%{d2} -all").unwrap();
        let Some(Mechanism::Exists(spec)) = record.terms.first().and_then(Term::mechanism) else {
            panic!("expected an exists mechanism");
        };
        assert!(spec.is_macro_expanded());
        assert_eq!(spec.macros, vec!['i', 'v', 'd']);

        assert_eq!(
            SpfRecord::parse("v=spf1 exists:%{i._spf.example.com")
                .unwrap_err()
                .kind,
            PermErrorKind::MacroSyntax
        );
    }

    #[test]
    fn static_findings_catch_plus_all_and_ptr() {
        let record = SpfRecord::parse("v=spf1 ptr +all").unwrap();
        let codes: Vec<FindingCode> = record
            .static_findings()
            .iter()
            .map(|finding| finding.code)
            .collect();
        assert!(codes.contains(&FindingCode::SpfPlusAll));
        assert!(codes.contains(&FindingCode::SpfPtrMechanism));
    }

    #[test]
    fn selection_distinguishes_none_one_and_several() {
        let none = vec!["google-site-verification=abc".to_owned()];
        assert_eq!(select_record(&none), RecordSelection::None);

        let one = vec![
            "google-site-verification=abc".to_owned(),
            "v=spf1 -all".to_owned(),
        ];
        assert_eq!(select_record(&one), RecordSelection::One("v=spf1 -all"));

        let several = vec![
            "v=spf1 -all".to_owned(),
            "v=spf1 ip4:1.2.3.4 -all".to_owned(),
        ];
        assert_eq!(select_record(&several), RecordSelection::Several(2));
    }

    // ── Lookup accounting ───────────────────────────────────────────────────

    #[test]
    fn counts_a_real_google_plus_sendgrid_record() {
        let report = expand(
            "example.com",
            "v=spf1 include:_spf.google.com include:sendgrid.net -all",
            &google_like_zone(),
        )
        .unwrap();

        // 2 top-level includes + 3 nested inside _spf.google.com.
        assert_eq!(report.terms_used, 5);
        assert_eq!(report.headroom(), 5);
        assert_eq!(report.void_lookups, 0);

        let by_cost = report.includes_by_cost();
        assert_eq!(
            by_cost,
            vec![
                ("_spf.google.com".to_owned(), 4),
                ("sendgrid.net".to_owned(), 1)
            ]
        );
    }

    /// The claim on the marketing page is this test.
    #[test]
    fn ten_lookups_pass_and_eleven_are_a_permerror() {
        // A chain of includes each costing exactly one.
        let mut zone = StaticZone::new();
        for index in 1..=12 {
            zone = zone.with(&format!("h{index}.example"), &["v=spf1 ip4:192.0.2.1 -all"]);
        }

        let ten: String = (1..=10)
            .map(|index| format!("include:h{index}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        let report = expand("example.com", &format!("v=spf1 {ten} -all"), &zone).unwrap();
        assert_eq!(report.terms_used, MAX_DNS_TERMS);
        assert_eq!(report.headroom(), 0);

        let eleven: String = (1..=11)
            .map(|index| format!("include:h{index}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        let error = expand("example.com", &format!("v=spf1 {eleven} -all"), &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::LookupLimitExceeded);
        assert_eq!(error.to_finding().code, FindingCode::SpfLookupLimitExceeded);
        assert!(error.detail.contains("11"), "{}", error.detail);
    }

    #[test]
    fn the_eleventh_term_is_charged_even_when_it_is_a_bare_mechanism() {
        let zone = StaticZone::new().with("example.com", &["v=spf1 -all"]);
        // ten `a` terms is fine, eleven is not — no includes involved.
        let ten = "a ".repeat(10);
        assert!(expand("example.com", &format!("v=spf1 {ten}-all"), &zone).is_ok());
        let eleven = "a ".repeat(11);
        assert_eq!(
            expand("example.com", &format!("v=spf1 {eleven}-all"), &zone)
                .unwrap_err()
                .kind,
            PermErrorKind::LookupLimitExceeded
        );
    }

    #[test]
    fn ten_lookups_warns_at_eight() {
        let mut zone = StaticZone::new();
        for index in 1..=9 {
            zone = zone.with(&format!("h{index}.example"), &["v=spf1 ip4:192.0.2.1 -all"]);
        }
        let eight: String = (1..=8)
            .map(|index| format!("include:h{index}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        let report = expand("example.com", &format!("v=spf1 {eight} -all"), &zone).unwrap();
        assert_eq!(report.terms_used, LOOKUP_WARN_THRESHOLD);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::SpfLookupLimitNear)
        );

        let seven: String = (1..=7)
            .map(|index| format!("include:h{index}.example"))
            .collect::<Vec<_>>()
            .join(" ");
        let report = expand("example.com", &format!("v=spf1 {seven} -all"), &zone).unwrap();
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::SpfLookupLimitNear)
        );
    }

    #[test]
    fn two_void_lookups_pass_and_three_are_a_permerror() {
        // `a:` names that do not exist are void lookups; the include targets do.
        let zone = StaticZone::new().with("live.example", &["v=spf1 ip4:192.0.2.1 -all"]);

        let two = "v=spf1 a:gone1.example a:gone2.example include:live.example -all";
        let report = expand("example.com", two, &zone).unwrap();
        assert_eq!(report.void_lookups, 2);
        assert_eq!(report.terms_used, 3);

        let three = "v=spf1 a:gone1.example a:gone2.example a:gone3.example -all";
        let error = expand("example.com", three, &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::VoidLimitExceeded);
        assert_eq!(error.to_finding().code, FindingCode::SpfVoidLimitExceeded);
    }

    #[test]
    fn an_include_pointing_at_a_dead_name_is_a_void_lookup() {
        let zone = StaticZone::new();
        let report = expand("example.com", "v=spf1 include:gone.example -all", &zone);
        // The target is void: one void lookup, not a permerror on its own.
        let report = report.unwrap();
        assert_eq!(report.void_lookups, 1);
        assert_eq!(report.terms_used, 1);
        assert!(report.tree.first().is_some_and(|node| node.void));
    }

    #[test]
    fn an_include_target_with_txt_but_no_spf_is_a_permerror() {
        let zone = StaticZone::new().with("weird.example", &["some-other-txt=1"]);
        let error = expand("example.com", "v=spf1 include:weird.example -all", &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::IncludeTargetHasNoRecord);
    }

    #[test]
    fn two_spf_records_at_an_include_target_are_a_permerror() {
        let zone = StaticZone::new().with("double.example", &["v=spf1 -all", "v=spf1 ~all"]);
        let error = expand("example.com", "v=spf1 include:double.example -all", &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::MultipleRecords);
    }

    #[test]
    fn an_include_loop_terminates_as_a_permerror() {
        let zone = StaticZone::new()
            .with("a.example", &["v=spf1 include:b.example -all"])
            .with("b.example", &["v=spf1 include:a.example -all"]);
        let error = expand("a.example", "v=spf1 include:b.example -all", &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::IncludeLoop);
    }

    #[test]
    fn mx_with_more_than_ten_hosts_is_a_permerror() {
        let hosts: Vec<String> = (1..=11).map(|index| format!("mx{index}.example")).collect();
        let zone = StaticZone::new().with(
            "example.com",
            &hosts.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let error = expand("example.com", "v=spf1 mx -all", &zone).unwrap_err();
        assert_eq!(error.kind, PermErrorKind::AddressLimitExceeded);
    }

    #[test]
    fn redirect_is_charged_only_when_no_all_is_present() {
        let zone = StaticZone::new().with("target.example", &["v=spf1 ip4:192.0.2.1 -all"]);

        let with_all = expand("example.com", "v=spf1 redirect=target.example -all", &zone).unwrap();
        assert_eq!(
            with_all.terms_used, 0,
            "RFC 7208 §6.1: `all` makes `redirect` unreachable, so it costs nothing"
        );

        let without_all = expand("example.com", "v=spf1 redirect=target.example", &zone).unwrap();
        assert_eq!(without_all.terms_used, 1);
    }

    #[test]
    fn exp_is_never_charged() {
        let zone = StaticZone::new();
        let report = expand("example.com", "v=spf1 exp=why.example -all", &zone).unwrap();
        assert_eq!(report.terms_used, 0);
        assert_eq!(report.void_lookups, 0);
    }

    #[test]
    fn ip4_ip6_and_all_cost_nothing() {
        let zone = StaticZone::new();
        let report = expand(
            "example.com",
            "v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.0/24 ip6:2001:db8::/32 -all",
            &zone,
        )
        .unwrap();
        assert_eq!(report.terms_used, 0);
    }

    #[test]
    fn a_macro_target_is_charged_but_not_expanded() {
        let zone = StaticZone::new();
        let report = expand(
            "example.com",
            "v=spf1 exists:%{i}._spf.example.com -all",
            &zone,
        )
        .unwrap();
        assert_eq!(report.terms_used, 1);
        assert_eq!(
            report.void_lookups, 0,
            "a name we cannot construct is not a void lookup"
        );
        assert!(report.macro_dependent);
        assert!(report.tree.first().is_some_and(|node| node.macro_dependent));
    }

    #[test]
    fn not_checked_charges_the_term_but_not_the_void_budget() {
        struct Shallow;
        impl SpfZone for Shallow {
            fn lookup(&self, query: &SpfQuery) -> SpfAnswer {
                match query.kind {
                    QueryKind::Txt => SpfAnswer::Found(vec!["v=spf1 a mx -all".to_owned()]),
                    _ => SpfAnswer::NotChecked,
                }
            }
        }
        let report = expand("example.com", "v=spf1 include:deep.example -all", &Shallow).unwrap();
        assert_eq!(report.terms_used, 3); // include + a + mx
        assert_eq!(report.void_lookups, 0);
    }

    #[test]
    fn transient_failures_are_reported_not_failed() {
        struct Sick;
        impl SpfZone for Sick {
            fn lookup(&self, _query: &SpfQuery) -> SpfAnswer {
                SpfAnswer::Transient("SERVFAIL".to_owned())
            }
        }
        let report = expand("example.com", "v=spf1 include:x.example -all", &Sick).unwrap();
        assert_eq!(report.void_lookups, 0);
        assert_eq!(report.transient_errors.len(), 1);
        assert!(report.transient_errors[0].contains("SERVFAIL"));
    }

    #[test]
    fn nested_subtree_costs_are_attributed_to_the_top_level_include() {
        let zone = StaticZone::new()
            .with(
                "vendor.example",
                &["v=spf1 include:deep1.example include:deep2.example -all"],
            )
            .with("deep1.example", &["v=spf1 a mx -all"])
            .with("deep2.example", &["v=spf1 ip4:192.0.2.1 -all"])
            .with("deep1.example.mx", &[])
            .with("small.example", &["v=spf1 ip4:198.51.100.1 -all"]);

        let report = expand(
            "example.com",
            "v=spf1 include:vendor.example include:small.example -all",
            &zone,
        )
        .unwrap();

        // vendor = 1 + deep1(1) + deep2(1) + a(1) + mx(1) = 5; small = 1.
        assert_eq!(report.terms_used, 6);
        let costs = report.includes_by_cost();
        assert_eq!(
            costs.first().map(|(name, _)| name.as_str()),
            Some("vendor.example")
        );
        assert_eq!(costs.first().map(|(_, cost)| *cost), Some(5));
        assert_eq!(costs.last().map(|(_, cost)| *cost), Some(1));
    }

    #[test]
    fn the_machine_can_be_driven_by_hand() {
        let mut expansion =
            SpfExpansion::start("example.com", "v=spf1 include:one.example -all").unwrap();
        let query = expansion.pending().expect("one query");
        assert_eq!(query.name, "one.example");
        assert_eq!(query.kind, QueryKind::Txt);
        expansion.answer(SpfAnswer::Found(vec![
            "v=spf1 ip4:192.0.2.1 -all".to_owned(),
        ]));
        assert_eq!(expansion.pending(), None);
        let report = expansion.finish().unwrap();
        assert_eq!(report.terms_used, 1);
    }
}
