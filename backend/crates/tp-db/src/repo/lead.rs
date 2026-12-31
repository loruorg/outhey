//! Queries and row structs for the `lead` aggregate.
//!
//! # What lives here
//!
//! Identity (normalisation, hashing, the dedupe lookup), the grid (keyset
//! pagination over `lead` with server-side filter, sort and search), the write
//! paths import and the API share, and the recycle bin.
//!
//! # The two rules this module exists to make unbreakable
//!
//! 1. **`email_normalized` is computed here and nowhere else.** The schema
//!    comment on `lead.email_normalized` says "Computed in Rust; never a
//!    generated column", and `email_normalization_version` is stamped on every
//!    row so a future policy change is a detectable re-normalisation rather
//!    than silent identity drift. [`normalize_email`] is that one place and
//!    [`EMAIL_NORMALIZATION_VERSION`] is the stamp.
//! 2. **No number shrinks without a named reason.** Nothing here deletes a
//!    lead. [`soft_delete`] moves it to the recycle bin with a `drop_reason`
//!    code and a `recoverable_until`; [`restore`] brings it back. The schema's
//!    `lead_delete_pair_chk` makes an anonymous delete impossible, and this
//!    module never tries.
//!
//! # Normalisation policy, version 1
//!
//! design-schema.md ("Leads and data"): NFKC + punycode, lowercase both parts,
//! **no** `+tag` stripping and **no** dot folding — those are Gmail behaviours
//! that merge distinct mailboxes at every other provider.
//!
//! The syntax half is not re-implemented here. `tp_domain::validate::
//! email_addr::EmailAddress` already parses RFC 5321 addr-spec, lowercases and
//! A-labels the domain, and exposes `comparison_key()` as the case-folded
//! dedupe key — with the `+tag` and dot rules spelled out on the method. One
//! address parser in the product is the point; this module adds the storage
//! shape (display form, hash, domain) around it.
//!
//! The one piece of the written policy version 1 does **not** do is Unicode
//! NFKC on the local part: the workspace has no `unicode-normalization`
//! dependency and `Cargo.toml` belongs to WP-01. That is exactly what the
//! version stamp is for — adding NFKC is version 2 and a re-normalisation
//! sweep, not a silent change of meaning.
//!
//! # Which reads are paginated, and how
//!
//! [`list`] is keyset-paginated on `(sort_column, id)` and is the only way to
//! walk the grid. `OFFSET` appears nowhere in this module. [`ids_for_action`]
//! is the bulk-verb read and takes an explicit pin so a job acts on exactly the
//! set that was counted. Everything else returns one row or a bounded set.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, ImportBatchId, LeadId, LeadLabelId, LeadListId, SuppressionEntryId, UserId,
    WorkspaceId,
};
use tp_domain::validate::email_addr::{AddressError, EmailAddress};
use uuid::Uuid;

use crate::error::DbError;
use crate::repo::segment::{Bind, CompiledFilter, bind_query_as};

/// The normalisation policy version stamped onto every row this module writes.
///
/// Bump only together with a re-normalisation sweep. A row carrying an older
/// version is not wrong, it is *differently* normalised, and the difference is
/// discoverable precisely because the number is on the row.
pub const EMAIL_NORMALIZATION_VERSION: i16 = 1;

/// The recycle-bin window. design-ux-flows.md §2.6.1: "deletes go to a recycle
/// state for 30 days". Our policy default, configurable per call — never a
/// claim about anything measured.
pub const DEFAULT_RECYCLE_DAYS: i64 = 30;

// ─────────────────────────────────────────────────────────────────────────────
// Identity
// ─────────────────────────────────────────────────────────────────────────────

/// Why an address could not become an identity.
///
/// Every variant maps to a `drop_reason` code, so a rejected row is never
/// anonymous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EmailProblem {
    /// Empty after trimming.
    #[error("the address is empty")]
    Empty,
    /// No `@`, or nothing after it.
    #[error("the address has no domain part")]
    NoDomain,
    /// Nothing before the `@`.
    #[error("the address has no local part")]
    NoLocalPart,
    /// Over the RFC 5321 ceiling of 254 octets.
    #[error("the address is longer than 254 octets")]
    TooLong,
    /// A character RFC 5322 does not allow in an unquoted local part.
    #[error("the local part contains a character that is not allowed")]
    IllegalLocalPart,
    /// The domain is not a hostname, or IDNA refused it.
    #[error("the domain is not a valid hostname")]
    IllegalDomain,
}

impl EmailProblem {
    /// The `drop_reason.code` this is reported as.
    ///
    /// All of them are `EMAIL_SYNTAX` today; the method exists so the mapping
    /// lives in one place when a future reason splits them.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "all variants map to EMAIL_SYNTAX today; the receiver is what lets a \
                  future reason split them without touching any call site"
    )]
    pub const fn drop_reason_code(self) -> &'static str {
        "EMAIL_SYNTAX"
    }
}

/// One address, in the three forms the schema stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEmail {
    /// Exactly as supplied, trimmed. Display form, case preserved.
    pub display: String,
    /// The dedupe key: lowercase, punycode domain.
    pub normalized: String,
    /// `sha256(normalized)`, so a suppression check never reads plaintext and
    /// an erasure tombstone can outlive the address.
    pub sha256: Vec<u8>,
    /// The domain, lowercase and punycoded.
    pub domain: String,
}

/// The RFC 5321 §4.5.3.1.1 ceiling on a local part, in octets.
pub const MAX_LOCAL_PART_OCTETS: usize = 64;

/// The RFC 5321 §4.5.3.1.3 ceiling on a whole reverse/forward path, in octets.
pub const MAX_ADDRESS_OCTETS: usize = 254;

/// Normalise one address. See the module docs for the policy.
#[allow(
    clippy::match_same_arms,
    reason = "LocalPart and ControlCharacter are named on purpose even though they land \
              on the same problem as the non_exhaustive catch-all: the explicit arms are \
              the record of which AddressError variants we have actually considered, and \
              collapsing them into `_` would hide the next new variant"
)]
pub fn normalize_email(raw: &str) -> Result<NormalizedEmail, EmailProblem> {
    let display = raw.trim();
    if display.is_empty() {
        return Err(EmailProblem::Empty);
    }
    // Shape first, before the parser sees it. Which `AddressError` variant the
    // crate produces for "@x.com" or an over-long local part is its business
    // and has changed between releases; the *reason we report* is a stored
    // `drop_reason` an operator reads and filters on, so it has to be ours and
    // it has to be stable. Splitting on the last `@` matches RFC 5321, where a
    // quoted local part may itself contain one.
    let Some(at) = display.rfind('@') else {
        return Err(EmailProblem::NoDomain);
    };
    if at == 0 {
        return Err(EmailProblem::NoLocalPart);
    }
    if at.saturating_add(1) >= display.len() {
        return Err(EmailProblem::NoDomain);
    }
    if display.len() > MAX_ADDRESS_OCTETS || at > MAX_LOCAL_PART_OCTETS {
        return Err(EmailProblem::TooLong);
    }
    let parsed = EmailAddress::parse(display).map_err(|error| match error {
        AddressError::AtSign => EmailProblem::NoDomain,
        AddressError::LocalPart(_) => EmailProblem::IllegalLocalPart,
        AddressError::Domain(_) => EmailProblem::IllegalDomain,
        AddressError::TooLong(_) => EmailProblem::TooLong,
        AddressError::ControlCharacter => EmailProblem::IllegalLocalPart,
        // `AddressError` is `#[non_exhaustive]`; a variant added later is a
        // syntax refusal we have not learned to name yet, and reporting it as
        // a syntax problem is honest.
        _ => EmailProblem::IllegalLocalPart,
    })?;
    if parsed.local().is_empty() {
        return Err(EmailProblem::NoLocalPart);
    }
    // Legal RFC 5321, never a real outreach target, and both are what a
    // mangled CSV column looks like. Refused with a named reason rather than
    // stored and bounced later.
    if parsed.domain_is_bare_hostname() || parsed.domain_is_literal() {
        return Err(EmailProblem::IllegalDomain);
    }
    let normalized = parsed.comparison_key();
    let sha256 = sha256_of(&normalized);
    Ok(NormalizedEmail {
        display: display.to_owned(),
        domain: parsed.domain().to_owned(),
        normalized,
        sha256,
    })
}

/// Lowercase and punycode a hostname. `None` when it is not one.
///
/// Delegates to the address parser rather than repeating its IDNA and label
/// rules: a second implementation would eventually disagree with the first,
/// and the two feed the same dedupe key. The probe local part is discarded.
#[must_use]
pub fn normalize_host(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let parsed = EmailAddress::parse(&format!("probe@{host}")).ok()?;
    if parsed.domain_is_literal() {
        return None;
    }
    Some(parsed.domain().to_owned())
}

/// `sha256` of a string, in the schema's `bytea` form.
#[must_use]
pub fn sha256_of(value: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hasher.finalize().to_vec()
}

/// Multi-label public suffixes we recognise when reducing a host to its
/// registrable domain.
///
/// **A heuristic, stated as one.** A full public-suffix list is a shipped data
/// file with its own update path; this covers the suffixes that actually appear
/// in outbound B2B lists. Company-level suppression and the per-company ceiling
/// read the result, so a miss under an unlisted multi-label suffix groups one
/// label too narrowly — it never groups too broadly, which is the direction
/// that would over-suppress.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "net.uk", "sch.uk", "com.au", "net.au",
    "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "co.za", "org.za", "com.br",
    "net.br", "com.mx", "com.ar", "co.in", "net.in", "org.in", "co.jp", "ne.jp", "or.jp", "com.sg",
    "com.hk", "com.tr", "com.pl", "com.cn", "net.cn", "org.cn", "co.kr", "com.tw", "co.il",
    "com.es", "com.pt", "com.ua", "co.id", "com.my", "com.ph", "com.vn", "co.th",
];

/// Reduce a hostname to its registrable domain (eTLD+1), lowercase.
///
/// Feeds `lead.company_domain`, which drives company-level suppression and the
/// per-recipient-company daily ceiling.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_host(host)?;
    let labels: Vec<&str> = host.split('.').collect();
    let mut take = 2_usize;
    if labels.len() >= 3 {
        let tail = labels
            .iter()
            .skip(labels.len().saturating_sub(2))
            .copied()
            .collect::<Vec<_>>()
            .join(".");
        if MULTI_LABEL_SUFFIXES.contains(&tail.as_str()) {
            take = 3;
        }
    }
    if labels.len() <= take {
        return Some(host);
    }
    Some(
        labels
            .iter()
            .skip(labels.len().saturating_sub(take))
            .copied()
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The registrable domain behind a `website` column or a bare hostname.
#[must_use]
pub fn host_of_website(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    registrable_domain(host)
}

/// The fallback identity for a lead with no address yet.
///
/// `LinkedIn` URN when there is one, else `normalized_full_name|company_domain` —
/// the rule written on `lead.identity_key`.
#[must_use]
pub fn identity_key(
    linkedin_urn: Option<&str>,
    full_name: Option<&str>,
    company_domain: Option<&str>,
) -> Option<String> {
    if let Some(urn) = linkedin_urn.map(str::trim).filter(|v| !v.is_empty()) {
        return Some(urn.to_lowercase());
    }
    let name = full_name.map(str::trim).filter(|v| !v.is_empty())?;
    let domain = company_domain.map(str::trim).filter(|v| !v.is_empty())?;
    let collapsed = name.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(format!(
        "{}|{}",
        collapsed.to_lowercase(),
        domain.to_lowercase()
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Rows
// ─────────────────────────────────────────────────────────────────────────────

/// The `lead` row, as every read here returns it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LeadRow {
    /// Primary key.
    pub id: LeadId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The address as supplied.
    pub email: Option<String>,
    /// The dedupe key.
    pub email_normalized: Option<String>,
    /// `sha256(email_normalized)`.
    pub email_sha256: Option<Vec<u8>>,
    /// Fallback identity when there is no address.
    pub identity_key: Option<String>,
    /// Given name.
    pub first_name: Option<String>,
    /// Family name.
    pub last_name: Option<String>,
    /// Whole name, when the source supplied one.
    pub full_name: Option<String>,
    /// Job title.
    pub title: Option<String>,
    /// Seniority band.
    pub seniority: Option<String>,
    /// Department.
    pub department: Option<String>,
    /// Phone, unformatted.
    pub phone: Option<String>,
    /// `LinkedIn` profile URL.
    pub linkedin_url: Option<String>,
    /// Company name.
    pub company_name: Option<String>,
    /// Registrable domain of the company.
    pub company_domain: Option<String>,
    /// Company website.
    pub website: Option<String>,
    /// Industry.
    pub industry: Option<String>,
    /// Headcount.
    pub employee_count: Option<i32>,
    /// City.
    pub city: Option<String>,
    /// State or region.
    pub state: Option<String>,
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// IANA zone.
    pub timezone_tz: Option<String>,
    /// How the zone was resolved.
    pub timezone_source: String,
    /// Current verification verdict.
    pub email_status: String,
    /// What asserted it. `bounce` outranks any provider.
    pub email_status_source: String,
    /// The `risky:*` refinement.
    pub email_status_sub: Option<String>,
    /// When it was last checked.
    pub email_checked_at: Option<DateTime<Utc>>,
    /// Classification label.
    pub label_id: Option<LeadLabelId>,
    /// Owner.
    pub owner_user_id: Option<UserId>,
    /// Lawful basis.
    pub consent_basis: String,
    /// Where consent came from.
    pub consent_source: Option<String>,
    /// Custom fields.
    pub custom: serde_json::Value,
    /// Denormalised list membership.
    pub list_ids: Vec<Uuid>,
    /// Sends.
    pub sent_count: i32,
    /// Opens.
    pub open_count: i32,
    /// Clicks.
    pub click_count: i32,
    /// Replies.
    pub reply_count: i32,
    /// Bounces.
    pub bounce_count: i32,
    /// First touch.
    pub first_contacted_at: Option<DateTime<Utc>>,
    /// Last touch.
    pub last_contacted_at: Option<DateTime<Utc>>,
    /// Last engagement of any kind.
    pub last_engaged_at: Option<DateTime<Utc>>,
    /// Campaigns actively sequencing this lead.
    pub active_campaign_count: i32,
    /// Suppression mirror.
    pub suppressed_at: Option<DateTime<Utc>>,
    /// Which entry suppressed it.
    pub suppression_entry_id: Option<SuppressionEntryId>,
    /// How the lead arrived.
    pub source_kind: String,
    /// The import that created it.
    pub created_by_import_batch_id: Option<ImportBatchId>,
    /// Set when this lead was merged away.
    pub merged_into_lead_id: Option<LeadId>,
    /// Per-lead pause across every campaign.
    pub sequence_paused_at: Option<DateTime<Utc>>,
    /// Recycle bin.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Why it was recycled — never null when `deleted_at` is set.
    pub delete_reason_code: Option<String>,
    /// Until when a restore is possible.
    pub recoverable_until: Option<DateTime<Utc>>,
    /// `If-Match` support.
    pub row_version: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

/// The select list, qualified for the grid query's `l` alias.
macro_rules! lead_columns {
    () => {
        "l.id, l.workspace_id, l.email, l.email_normalized, l.email_sha256, l.identity_key, \
         l.first_name, l.last_name, l.full_name, l.title, l.seniority, l.department, l.phone, \
         l.linkedin_url, l.company_name, l.company_domain, l.website, l.industry, \
         l.employee_count, l.city, l.state, l.country, l.timezone_tz, l.timezone_source, \
         l.email_status, l.email_status_source, l.email_status_sub, l.email_checked_at, \
         l.label_id, l.owner_user_id, l.consent_basis, l.consent_source, l.custom, l.list_ids, \
         l.sent_count, l.open_count, l.click_count, l.reply_count, l.bounce_count, \
         l.first_contacted_at, l.last_contacted_at, l.last_engaged_at, l.active_campaign_count, \
         l.suppressed_at, l.suppression_entry_id, l.source_kind, l.created_by_import_batch_id, \
         l.merged_into_lead_id, l.sequence_paused_at, l.deleted_at, l.delete_reason_code, \
         l.recoverable_until, l.row_version, l.created_at, l.updated_at"
    };
}

/// The same list, unqualified, for statements with no alias.
macro_rules! lead_columns_bare {
    () => {
        "id, workspace_id, email, email_normalized, email_sha256, identity_key, \
         first_name, last_name, full_name, title, seniority, department, phone, \
         linkedin_url, company_name, company_domain, website, industry, \
         employee_count, city, state, country, timezone_tz, timezone_source, \
         email_status, email_status_source, email_status_sub, email_checked_at, \
         label_id, owner_user_id, consent_basis, consent_source, custom, list_ids, \
         sent_count, open_count, click_count, reply_count, bounce_count, \
         first_contacted_at, last_contacted_at, last_engaged_at, active_campaign_count, \
         suppressed_at, suppression_entry_id, source_kind, created_by_import_batch_id, \
         merged_into_lead_id, sequence_paused_at, deleted_at, delete_reason_code, \
         recoverable_until, row_version, created_at, updated_at"
    };
}

/// Everything a write path supplies for one lead.
///
/// `None` means "the source said nothing", which is not "the source said
/// empty" — which is why every field is an `Option` and why a `fill_empty`
/// import never writes a `None`.
#[derive(Debug, Clone, Default)]
pub struct LeadInput {
    /// The address, already normalised. `None` for an identity-key-only lead.
    pub email: Option<NormalizedEmail>,
    /// Fallback identity.
    pub identity_key: Option<String>,
    /// Given name.
    pub first_name: Option<String>,
    /// Family name.
    pub last_name: Option<String>,
    /// Whole name.
    pub full_name: Option<String>,
    /// Job title.
    pub title: Option<String>,
    /// Seniority.
    pub seniority: Option<String>,
    /// Department.
    pub department: Option<String>,
    /// Phone.
    pub phone: Option<String>,
    /// `LinkedIn` URL.
    pub linkedin_url: Option<String>,
    /// `LinkedIn` URN.
    pub linkedin_urn: Option<String>,
    /// Company.
    pub company_name: Option<String>,
    /// Registrable company domain.
    pub company_domain: Option<String>,
    /// Website.
    pub website: Option<String>,
    /// Industry.
    pub industry: Option<String>,
    /// Headcount.
    pub employee_count: Option<i32>,
    /// City.
    pub city: Option<String>,
    /// State.
    pub state: Option<String>,
    /// ISO 3166-1 alpha-2, uppercase.
    pub country: Option<String>,
    /// IANA zone.
    pub timezone_tz: Option<String>,
    /// How the zone was resolved.
    pub timezone_source: Option<String>,
    /// Custom field values, already validated against `custom_field`.
    pub custom: BTreeMap<String, serde_json::Value>,
    /// Lawful basis.
    pub consent_basis: Option<String>,
    /// Where consent came from.
    pub consent_source: Option<String>,
    /// Owner.
    pub owner_user_id: Option<UserId>,
    /// How the lead arrived.
    pub source_kind: String,
    /// Free-form provenance reference.
    pub source_ref: Option<String>,
    /// The import that created it.
    pub created_by_import_batch_id: Option<ImportBatchId>,
    /// Who created it.
    pub created_by_user_id: Option<UserId>,
}

impl LeadInput {
    /// A blank input carrying only its provenance.
    #[must_use]
    pub fn new(source_kind: impl Into<String>) -> Self {
        Self {
            source_kind: source_kind.into(),
            ..Self::default()
        }
    }

    /// The identity this input dedupes on, if it has one.
    #[must_use]
    pub fn identity(&self) -> Option<LeadIdentity> {
        if let Some(email) = &self.email {
            return Some(LeadIdentity::Email(email.sha256.clone()));
        }
        self.identity_key.clone().map(LeadIdentity::Key)
    }
}

/// What makes two rows the same person.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeadIdentity {
    /// `sha256(email_normalized)`.
    Email(Vec<u8>),
    /// The `identity_key` fallback.
    Key(String),
}

/// How an existing lead is written when an import collides with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// Leave the existing row untouched.
    Skip,
    /// Write only where the stored value is null. The default, and what makes
    /// "re-import an updated export to fill new fields" safe.
    FillEmpty,
    /// Overwrite every mapped field. Still never touches verification status,
    /// label, owner or consent — the protected fields of design-ux-flows
    /// §2.6.3.
    OverwriteMapped,
}

impl WriteMode {
    /// Parse the wire value of `import_batch.dedupe_mode`.
    ///
    /// `allow_duplicate` is deliberately absent: it is an insert policy, not a
    /// write mode, and it never reaches an update path.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "skip" => Some(Self::Skip),
            "fill_empty" => Some(Self::FillEmpty),
            "overwrite_mapped" => Some(Self::OverwriteMapped),
            _ => None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Writes
// ─────────────────────────────────────────────────────────────────────────────

fn custom_json(input: &LeadInput) -> serde_json::Value {
    serde_json::Value::Object(
        input
            .custom
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

/// Insert one lead, returning the stored row.
///
/// The id is minted by the caller so the row and the jobs that reference it are
/// written in one transaction (SPEC.md §7.26).
pub async fn insert(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
    input: &LeadInput,
    now: DateTime<Utc>,
) -> Result<LeadRow, DbError> {
    sqlx::query_as::<_, LeadRow>(concat!(
        "insert into lead (id, workspace_id, email, email_normalized, \
             email_normalization_version, email_sha256, identity_key, first_name, last_name, \
             full_name, title, seniority, department, phone, linkedin_url, linkedin_urn, \
             company_name, company_domain, website, industry, employee_count, city, state, \
             country, timezone_tz, timezone_source, consent_basis, consent_source, \
             owner_user_id, custom, source_kind, source_ref, created_by_import_batch_id, \
             created_by_user_id, created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19, $20, $21, $22, $23, $24, $25, coalesce($26, 'none'), \
             coalesce($27, 'unknown'), $28, $29, $30, $31, $32, $33, $34, $35, $35) \
         returning ",
        lead_columns_bare!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(input.email.as_ref().map(|email| email.display.clone()))
    .bind(input.email.as_ref().map(|email| email.normalized.clone()))
    .bind(EMAIL_NORMALIZATION_VERSION)
    .bind(input.email.as_ref().map(|email| email.sha256.clone()))
    .bind(input.identity_key.clone())
    .bind(input.first_name.clone())
    .bind(input.last_name.clone())
    .bind(input.full_name.clone())
    .bind(input.title.clone())
    .bind(input.seniority.clone())
    .bind(input.department.clone())
    .bind(input.phone.clone())
    .bind(input.linkedin_url.clone())
    .bind(input.linkedin_urn.clone())
    .bind(input.company_name.clone())
    .bind(input.company_domain.clone())
    .bind(input.website.clone())
    .bind(input.industry.clone())
    .bind(input.employee_count)
    .bind(input.city.clone())
    .bind(input.state.clone())
    .bind(input.country.clone())
    .bind(input.timezone_tz.clone())
    .bind(input.timezone_source.clone())
    .bind(input.consent_basis.clone())
    .bind(input.consent_source.clone())
    .bind(input.owner_user_id.map(|id| id.as_uuid()))
    .bind(custom_json(input))
    .bind(input.source_kind.clone())
    .bind(input.source_ref.clone())
    .bind(input.created_by_import_batch_id.map(|id| id.as_uuid()))
    .bind(input.created_by_user_id.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// The columns an import or API update may write, in bind order.
const UPDATABLE_COLUMNS: &[&str] = &[
    "first_name",
    "last_name",
    "full_name",
    "title",
    "seniority",
    "department",
    "phone",
    "linkedin_url",
    "linkedin_urn",
    "company_name",
    "company_domain",
    "website",
    "industry",
    "city",
    "state",
    "country",
    "timezone_tz",
];

/// Apply an update to an existing lead.
///
/// `FillEmpty` renders `coalesce(stored, new)`, so a value already on the row
/// always wins. `OverwriteMapped` renders `coalesce(new, stored)`, so a column
/// the source did not mention is still left alone.
///
/// Neither mode writes `email_status`, `label_id`, `owner_user_id` or consent:
/// those are the protected fields, and an import that could silently
/// un-verify a lead is an import that eventually will.
pub async fn apply_update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
    input: &LeadInput,
    mode: WriteMode,
    now: DateTime<Utc>,
) -> Result<Option<LeadRow>, DbError> {
    if mode == WriteMode::Skip {
        return find(conn, workspace, id).await;
    }
    let (sql, _) = update_statement(mode);
    let mut statement = sqlx::query_as::<_, LeadRow>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(now);
    for column in UPDATABLE_COLUMNS {
        let value = match *column {
            "first_name" => input.first_name.clone(),
            "last_name" => input.last_name.clone(),
            "full_name" => input.full_name.clone(),
            "title" => input.title.clone(),
            "seniority" => input.seniority.clone(),
            "department" => input.department.clone(),
            "phone" => input.phone.clone(),
            "linkedin_url" => input.linkedin_url.clone(),
            "linkedin_urn" => input.linkedin_urn.clone(),
            "company_name" => input.company_name.clone(),
            "company_domain" => input.company_domain.clone(),
            "website" => input.website.clone(),
            "industry" => input.industry.clone(),
            "city" => input.city.clone(),
            "state" => input.state.clone(),
            "country" => input.country.clone(),
            _ => input.timezone_tz.clone(),
        };
        statement = statement.bind(value);
    }
    statement
        .bind(input.employee_count)
        .bind(custom_json(input))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// Render the update statement for a mode. Split out so a test can read the
/// SQL without a database.
fn update_statement(mode: WriteMode) -> (String, usize) {
    let mut sets: Vec<String> = Vec::with_capacity(UPDATABLE_COLUMNS.len() + 4);
    for (offset, column) in UPDATABLE_COLUMNS.iter().enumerate() {
        let slot = offset + 3;
        sets.push(match mode {
            WriteMode::FillEmpty => format!("{column} = coalesce({column}, ${slot})"),
            _ => format!("{column} = coalesce(${slot}, {column})"),
        });
    }
    let employee_slot = UPDATABLE_COLUMNS.len() + 3;
    sets.push(match mode {
        WriteMode::FillEmpty => {
            format!("employee_count = coalesce(employee_count, ${employee_slot})")
        }
        _ => format!("employee_count = coalesce(${employee_slot}, employee_count)"),
    });
    // JSONB merge is the same decision in the other direction: on a duplicate
    // key, the right-hand operand wins.
    let custom_slot = employee_slot + 1;
    sets.push(match mode {
        WriteMode::FillEmpty => format!("custom = ${custom_slot} || custom"),
        _ => format!("custom = custom || ${custom_slot}"),
    });
    sets.push("row_version = row_version + 1".to_owned());
    sets.push("updated_at = $2".to_owned());
    let id_slot = custom_slot + 1;
    let sql = format!(
        "update lead set {} where workspace_id = $1 and id = ${id_slot} and deleted_at is null \
         returning {}",
        sets.join(", "),
        lead_columns_bare!()
    );
    (sql, id_slot)
}

/// Move leads to the recycle bin.
///
/// Never a `DELETE`. `reason_code` must exist in `drop_reason`; the schema's
/// `lead_delete_pair_chk` refuses an anonymous delete, which is the binding
/// rule expressed as a constraint rather than as a convention.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[LeadId],
    reason_code: &str,
    now: DateTime<Utc>,
    recycle_days: i64,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(LeadId::as_uuid).collect();
    let until = now + chrono::Duration::days(recycle_days.max(0));
    let result = sqlx::query(
        "update lead set deleted_at = $3, delete_reason_code = $4, recoverable_until = $5, \
                row_version = row_version + 1, updated_at = $3 \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(now)
    .bind(reason_code)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Bring recycled leads back.
///
/// Returns the ids that actually came back. An id missing from the result was
/// past `recoverable_until`, erased, or its address was re-imported meanwhile —
/// so the caller can say *which* and *why* rather than reporting a smaller
/// number.
pub async fn restore(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[LeadId],
    now: DateTime<Utc>,
) -> Result<Vec<LeadId>, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(LeadId::as_uuid).collect();
    let rows: Vec<(LeadId,)> = sqlx::query_as(
        "update lead set deleted_at = null, delete_reason_code = null, recoverable_until = null, \
                row_version = row_version + 1, updated_at = $3 \
          where workspace_id = $1 and id = any($2) and deleted_at is not null \
            and erased_at is null and (recoverable_until is null or recoverable_until >= $3) \
          returning id",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(now)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Mirror a suppression decision onto the grid.
///
/// The authoritative check is against `suppression_entry` at enqueue **and** at
/// send; this column exists only so the grid can filter without a join.
pub async fn mark_suppressed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    hashes: &[Vec<u8>],
    entry: SuppressionEntryId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update lead set suppressed_at = $3, suppression_entry_id = $4, updated_at = $3 \
          where workspace_id = $1 and email_sha256 = any($2) and deleted_at is null \
            and suppressed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(hashes)
    .bind(now)
    .bind(entry.as_uuid())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Mirror a domain- or company-level suppression onto the grid.
pub async fn mark_suppressed_by_domain(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: &str,
    include_subdomains: bool,
    entry: SuppressionEntryId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update lead set suppressed_at = $3, suppression_entry_id = $4, updated_at = $3 \
          where workspace_id = $1 and deleted_at is null and suppressed_at is null \
            and (company_domain = $2 \
                 or split_part(email_normalized, '@', 2) = $2 \
                 or ($5 and (company_domain like '%.' || $2 \
                             or split_part(email_normalized, '@', 2) like '%.' || $2)))",
    )
    .bind(workspace.as_uuid())
    .bind(domain)
    .bind(now)
    .bind(entry.as_uuid())
    .bind(include_subdomains)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Clear the mirror for one entry, after an unsuppression.
pub async fn clear_suppression_mirror(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    entry: SuppressionEntryId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update lead set suppressed_at = null, suppression_entry_id = null, updated_at = $3 \
          where workspace_id = $1 and suppression_entry_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(entry.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Record a verification verdict on the lead.
///
/// The `email_status_source <> 'bounce'` guard is design-ux-flows §2.6.6 as
/// SQL: a hard bounce outranks any provider assertion, so a later provider
/// result never overwrites one.
pub async fn set_email_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
    address: &str,
    status: &str,
    sub_status: Option<&str>,
    source: &str,
    provider_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update lead set email_status = $3, email_status_sub = $4, email_status_source = $5, \
                email_status_provider_id = $6, email_checked_at = $7, updated_at = $7 \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and email_normalized = $8 and (email_status_source <> 'bounce' or $5 = 'bounce')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(status)
    .bind(sub_status)
    .bind(source)
    .bind(provider_id)
    .bind(now)
    .bind(address)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Set the owner on a set of leads — the assign / round-robin write.
pub async fn assign_owner(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[LeadId],
    owner: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(LeadId::as_uuid).collect();
    let result = sqlx::query(
        "update lead set owner_user_id = $3, row_version = row_version + 1, updated_at = $4 \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(owner.map(|id| id.as_uuid()))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Pause one lead across every campaign (F-208).
pub async fn pause_all(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update lead set sequence_paused_at = $3, sequence_pause_reason = $4, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

// ─────────────────────────────────────────────────────────────────────────────
// Reads
// ─────────────────────────────────────────────────────────────────────────────

/// One lead by id. Recycled rows included, so the recycle bin can render them
/// and so "why is this lead not here" can answer with the row itself.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
) -> Result<Option<LeadRow>, DbError> {
    sqlx::query_as::<_, LeadRow>(concat!(
        "select ",
        lead_columns!(),
        " from lead as l where l.workspace_id = $1 and l.id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One lead by normalised address, including recycled ones.
pub async fn find_by_email(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    normalized: &str,
) -> Result<Option<LeadRow>, DbError> {
    sqlx::query_as::<_, LeadRow>(concat!(
        "select ",
        lead_columns!(),
        " from lead as l where l.workspace_id = $1 and l.email_normalized = $2 \
          order by l.deleted_at nulls first limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(normalized)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The existing-identity lookup the import dedupe pass runs once per chunk.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ExistingIdentity {
    /// The lead already in this workspace.
    pub id: LeadId,
    /// Its identity hash, for matching back to the candidate.
    pub email_sha256: Option<Vec<u8>>,
    /// Its fallback identity.
    pub identity_key: Option<String>,
    /// When it was last contacted — the input to the recency rule.
    pub last_contacted_at: Option<DateTime<Utc>>,
    /// Whether it is being sequenced right now, which is what
    /// `dedupe_scope = workspace_and_active_campaigns` turns on.
    pub active_campaign_count: i32,
    /// Lists it already belongs to.
    pub list_ids: Vec<Uuid>,
    /// Whether it is already suppressed.
    pub suppressed_at: Option<DateTime<Utc>>,
}

/// Find the live leads matching any of these identities.
///
/// One round trip per chunk, never one per row: an import of a million rows
/// issuing a query per row would spend its whole runtime in latency.
pub async fn identities_present(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    hashes: &[Vec<u8>],
    keys: &[String],
) -> Result<Vec<ExistingIdentity>, DbError> {
    sqlx::query_as::<_, ExistingIdentity>(
        "select id, email_sha256, identity_key, last_contacted_at, active_campaign_count, \
                list_ids, suppressed_at \
           from lead \
          where workspace_id = $1 and deleted_at is null \
            and (email_sha256 = any($2) or identity_key = any($3))",
    )
    .bind(workspace.as_uuid())
    .bind(hashes)
    .bind(keys)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A bounded slice of one campaign's still-to-be-contacted audience, whole rows.
///
/// The pre-flight render check reads this: it needs the same `lead` columns the
/// send path renders from, because a per-lead render check that read a
/// *different* set of columns would answer a different question than the
/// executor does. `state in ('pending','in_sequence')` and `deleted_at is null`
/// are the same predicates [`crate::repo::scheduled_send::remaining_lead_count`]
/// counts with, so the sample is drawn from exactly the population that figure
/// describes.
///
/// Ordered by `l.id` — the primary key, so the walk is an index scan and the
/// slice is stable between two runs over an unchanged audience. `limit` is
/// clamped: this is a whole-row read and an unbounded one would pull an entire
/// audience into a job's memory.
pub async fn campaign_audience_sample(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    limit: i64,
) -> Result<Vec<LeadRow>, DbError> {
    sqlx::query_as::<_, LeadRow>(concat!(
        "select ",
        lead_columns!(),
        " from campaign_lead cl \
           join lead l on l.id = cl.lead_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 \
            and cl.state in ('pending','in_sequence') \
            and l.deleted_at is null \
          order by l.id limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(limit.clamp(1, MAX_AUDIENCE_SAMPLE))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The ceiling [`campaign_audience_sample`] clamps to.
///
/// A whole `lead` row is wide. Ten thousand of them is a bounded, predictable
/// allocation; an audience-sized one is not, and the caller that asked for it
/// would discover the limit as an OOM rather than as a number.
pub const MAX_AUDIENCE_SAMPLE: i64 = 10_000;

/// Which column the grid sorts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortKey {
    /// Newest first, the default. Backed by `lead_grid_created_idx`.
    #[default]
    CreatedAt,
    /// Alphabetical by address. Backed by `lead_grid_email_idx`.
    Email,
    /// Alphabetical by company. Backed by `lead_grid_company_idx`.
    CompanyName,
    /// Backed by `lead_grid_last_contacted_idx`.
    LastContactedAt,
}

impl SortKey {
    /// Parse the wire value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "created_at" => Some(Self::CreatedAt),
            "email" => Some(Self::Email),
            "company_name" => Some(Self::CompanyName),
            "last_contacted_at" => Some(Self::LastContactedAt),
            _ => None,
        }
    }

    /// The column expression, qualified for the grid query.
    #[must_use]
    pub const fn column(self) -> &'static str {
        match self {
            Self::CreatedAt => "l.created_at",
            Self::Email => "l.email_normalized",
            Self::CompanyName => "l.company_name",
            Self::LastContactedAt => "l.last_contacted_at",
        }
    }

    /// The index that serves this sort, named so an operator reading a plan can
    /// tell whether they got it.
    #[must_use]
    pub const fn index_name(self) -> &'static str {
        match self {
            Self::CreatedAt => "lead_grid_created_idx",
            Self::Email => "lead_grid_email_idx",
            Self::CompanyName => "lead_grid_company_idx",
            Self::LastContactedAt => "lead_grid_last_contacted_idx",
        }
    }

    /// The cast a cursor's text value needs to compare against this column.
    const fn cursor_cast(self) -> &'static str {
        match self {
            Self::CreatedAt | Self::LastContactedAt => "timestamptz",
            Self::Email | Self::CompanyName => "text",
        }
    }
}

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    /// Ascending.
    Asc,
    /// Descending — the grid default.
    #[default]
    Desc,
}

impl SortOrder {
    /// Parse the wire value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "asc" => Some(Self::Asc),
            "desc" => Some(Self::Desc),
            _ => None,
        }
    }

    const fn keyword(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    const fn comparator(self) -> &'static str {
        match self {
            Self::Asc => ">",
            Self::Desc => "<",
        }
    }
}

/// The keyset cursor.
///
/// **`OFFSET` is banned in this flow** (design-ux-flows §2.6.1), so the page
/// boundary is the last row's `(sort_value, id)` and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeadCursor {
    /// The sort this cursor was minted for. Replaying it against a different
    /// sort is a `cursor_mismatch`, never a silently wrong page.
    pub sort: SortKey,
    /// The direction it was minted for.
    pub order: SortOrder,
    /// The last row's sort value as text. `None` when that value was null,
    /// which is why the SQL carries an explicit null branch.
    pub value: Option<String>,
    /// The last row's id, which breaks every tie.
    pub id: LeadId,
}

impl LeadCursor {
    /// Encode as an opaque token.
    #[must_use]
    pub fn to_token(&self) -> String {
        use base64::Engine as _;
        let json = serde_json::to_vec(self).unwrap_or_default();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
    }

    /// Decode a token. `None` for anything that is not one of ours.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token)
            .ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

/// Everything the grid can ask for.
///
/// The query-string surface (design-api.md §4.11.2) and the compiled filter
/// tree (§4.11.4) both land here; the tree arrives already compiled by
/// [`crate::repo::segment`], so no caller-supplied text reaches SQL.
#[derive(Debug, Default)]
pub struct LeadQuery {
    /// Restrict to one list, through the `list_ids` mirror and its GIN index.
    pub list_id: Option<LeadListId>,
    /// Restrict to these verification statuses.
    pub email_status: Vec<String>,
    /// Restrict to one label.
    pub label_id: Option<LeadLabelId>,
    /// Restrict to one owner.
    pub owner_user_id: Option<UserId>,
    /// `Some(true)` → only suppressed; `Some(false)` → only not suppressed.
    pub suppressed: Option<bool>,
    /// Substring match across email, name and company. Served by
    /// `lead_search_trgm`.
    pub q: Option<String>,
    /// Created at or after.
    pub created_after: Option<DateTime<Utc>>,
    /// Created before.
    pub created_before: Option<DateTime<Utc>>,
    /// Last contacted at or after.
    pub last_contacted_after: Option<DateTime<Utc>>,
    /// Last contacted before.
    pub last_contacted_before: Option<DateTime<Utc>>,
    /// Created by this import batch — the "show me what this import did" read.
    pub created_by_import_batch_id: Option<ImportBatchId>,
    /// A compiled filter tree, when the caller sent one.
    pub filter: Option<CompiledFilter>,
    /// Show the recycle bin instead of the live grid.
    pub include_deleted: bool,
    /// Sort column.
    pub sort: SortKey,
    /// Sort direction.
    pub order: SortOrder,
    /// Page boundary.
    pub cursor: Option<LeadCursor>,
    /// Page size. The SQL clamps it again.
    pub limit: i64,
}

/// One page of the grid.
#[derive(Debug)]
pub struct LeadPage {
    /// The rows, in sort order.
    pub rows: Vec<LeadRow>,
    /// The cursor for the next page, or `None` at the end.
    pub next_cursor: Option<LeadCursor>,
}

/// Build the shared `where` clause. `$1` is already spent on `workspace_id`.
fn predicates(query: &LeadQuery) -> (String, Vec<Bind>) {
    let mut binds: Vec<Bind> = Vec::new();
    let mut clauses: Vec<String> = vec!["l.workspace_id = $1".to_owned()];

    macro_rules! add {
        ($bind:expr, $template:literal) => {{
            binds.push($bind);
            let slot = binds.len() + 1;
            clauses.push($template.replace("$$", &format!("${slot}")));
        }};
    }

    if query.include_deleted {
        clauses.push("l.deleted_at is not null".to_owned());
    } else {
        clauses.push("l.deleted_at is null".to_owned());
    }
    if let Some(list) = query.list_id {
        add!(
            Bind::UuidList(vec![list.as_uuid()]),
            "l.list_ids @> $$::uuid[]"
        );
    }
    if !query.email_status.is_empty() {
        add!(
            Bind::TextList(query.email_status.clone()),
            "l.email_status = any($$)"
        );
    }
    if let Some(label) = query.label_id {
        add!(Bind::Uuid(label.as_uuid()), "l.label_id = $$");
    }
    if let Some(owner) = query.owner_user_id {
        add!(Bind::Uuid(owner.as_uuid()), "l.owner_user_id = $$");
    }
    if let Some(batch) = query.created_by_import_batch_id {
        add!(
            Bind::Uuid(batch.as_uuid()),
            "l.created_by_import_batch_id = $$"
        );
    }
    match query.suppressed {
        Some(true) => clauses.push("l.suppressed_at is not null".to_owned()),
        Some(false) => clauses.push("l.suppressed_at is null".to_owned()),
        None => {}
    }
    if let Some(text) = query.q.as_ref().filter(|value| !value.trim().is_empty()) {
        add!(
            Bind::Text(format!(
                "%{}%",
                crate::repo::segment::escape_like(&text.trim().to_lowercase())
            )),
            "l.search_text like $$"
        );
    }
    if let Some(at) = query.created_after {
        add!(Bind::Time(at), "l.created_at >= $$");
    }
    if let Some(at) = query.created_before {
        add!(Bind::Time(at), "l.created_at < $$");
    }
    if let Some(at) = query.last_contacted_after {
        add!(Bind::Time(at), "l.last_contacted_at >= $$");
    }
    if let Some(at) = query.last_contacted_before {
        add!(Bind::Time(at), "l.last_contacted_at < $$");
    }
    if let Some(filter) = &query.filter {
        let (sql, mut filter_binds) = filter.renumbered(binds.len() + 1);
        clauses.push(sql);
        binds.append(&mut filter_binds);
    }
    (clauses.join(" and "), binds)
}

/// One page of leads, keyset-paginated.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    query: &LeadQuery,
) -> Result<LeadPage, DbError> {
    let (where_sql, mut binds) = predicates(query);
    let mut keyset = String::new();
    if let Some(cursor) = &query.cursor {
        // Nulls sort last in both directions, matching the index definitions,
        // so the cursor comparison names the null case explicitly rather than
        // trusting three-valued logic to do the right thing.
        let column = query.sort.column();
        let cmp = query.order.comparator();
        if let Some(value) = &cursor.value {
            binds.push(Bind::Text(value.clone()));
            let value_slot = binds.len() + 1;
            binds.push(Bind::Uuid(cursor.id.as_uuid()));
            let id_slot = binds.len() + 1;
            keyset = format!(
                " and ({column} is null or ({column}, l.id) {cmp} \
                 (${value_slot}::text::{cast}, ${id_slot}))",
                cast = query.sort.cursor_cast()
            );
        } else {
            binds.push(Bind::Uuid(cursor.id.as_uuid()));
            let id_slot = binds.len() + 1;
            keyset = format!(" and {column} is null and l.id {cmp} ${id_slot}");
        }
    }
    let limit = query.limit.clamp(1, 500);
    let sql = format!(
        "select {columns} from lead as l where {where_sql}{keyset} \
         order by {sort} {order} nulls last, l.id {order} limit {take}",
        columns = lead_columns!(),
        sort = query.sort.column(),
        order = query.order.keyword(),
        take = limit.saturating_add(1),
    );
    let statement =
        sqlx::query_as::<_, LeadRow>(sqlx::AssertSqlSafe(sql)).bind(workspace.as_uuid());
    let mut rows = bind_query_as(statement, &binds).fetch_all(conn).await?;

    let next_cursor = if i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit {
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        rows.last().map(|row| LeadCursor {
            sort: query.sort,
            order: query.order,
            value: sort_value(row, query.sort),
            id: row.id,
        })
    } else {
        None
    };
    Ok(LeadPage { rows, next_cursor })
}

/// The cursor value for one row under one sort.
fn sort_value(row: &LeadRow, sort: SortKey) -> Option<String> {
    match sort {
        SortKey::CreatedAt => Some(row.created_at.to_rfc3339()),
        SortKey::Email => row.email_normalized.clone(),
        SortKey::CompanyName => row.company_name.clone(),
        SortKey::LastContactedAt => row.last_contacted_at.map(|at| at.to_rfc3339()),
    }
}

/// How a count was obtained. The grid renders the difference rather than
/// hiding it (design-ux-flows §2.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountSource {
    /// A real `count(*)`.
    Exact,
    /// The planner's row estimate for the same predicate.
    PlannerEstimate,
}

impl CountSource {
    /// The wire value, matching `segment.count_source`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::PlannerEstimate => "planner_estimate",
        }
    }
}

/// A count and the honest label for how it was obtained.
#[derive(Debug, Clone, Copy)]
pub struct LeadCount {
    /// The number.
    pub value: i64,
    /// How it was obtained.
    pub source: CountSource,
}

/// How many leads this workspace currently stores.
///
/// The **level** behind `contacts_stored`: recycled leads are excluded, because
/// a lead in the recycle bin is not stored capacity the customer is using — it
/// is capacity they have already asked to give back, and billing for it during
/// the recovery window would make the bin a trap.
///
/// Exact, always, and one indexed count. This is a number that appears on an
/// invoice and gates an import, so [`count_estimate`] is not an acceptable
/// source for it at any size.
pub async fn count_live(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<i64, DbError> {
    let total: i64 = sqlx::query_scalar(
        "select count(*) from lead where workspace_id = $1 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(total)
}

/// Count the leads a query matches, exactly.
///
/// **Every destructive, paid or send-affecting bulk action calls this**, never
/// the estimate: an `≈` at the moment of an irreversible paid action is
/// precisely the failure design-ux-flows §2.6.1 exists to prevent.
pub async fn count_exact(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    query: &LeadQuery,
) -> Result<LeadCount, DbError> {
    let (where_sql, binds) = predicates(query);
    let sql = format!("select count(*) from lead as l where {where_sql}");
    let statement = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(sql)).bind(workspace.as_uuid());
    let (value,) = bind_query_as(statement, &binds).fetch_one(conn).await?;
    Ok(LeadCount {
        value,
        source: CountSource::Exact,
    })
}

/// The planner's estimate for the same predicate — for browsing at scale only.
pub async fn count_estimate(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    query: &LeadQuery,
) -> Result<LeadCount, DbError> {
    let (where_sql, binds) = predicates(query);
    let sql = format!("explain (format json) select 1 from lead as l where {where_sql}");
    let statement = sqlx::query_as::<_, (serde_json::Value,)>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid());
    let (plan,) = bind_query_as(statement, &binds).fetch_one(conn).await?;
    let rows = plan
        .get(0)
        .and_then(|entry| entry.get("Plan"))
        .and_then(|entry| entry.get("Plan Rows"))
        .and_then(serde_json::Value::as_i64)
        .unwrap_or_default();
    Ok(LeadCount {
        value: rows,
        source: CountSource::PlannerEstimate,
    })
}

/// The ids a bulk action will act on, pinned to a boundary.
///
/// The pin makes "act on exactly what was counted" true: a lead created after
/// the confirmation sorts above `pinned_max_id` and is reported as an
/// "appeared after confirmation" line instead of being silently included.
pub async fn ids_for_action(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    query: &LeadQuery,
    pinned_max_id: Option<LeadId>,
    limit: i64,
) -> Result<Vec<LeadId>, DbError> {
    let (where_sql, mut binds) = predicates(query);
    let mut pin = String::new();
    if let Some(boundary) = pinned_max_id {
        binds.push(Bind::Uuid(boundary.as_uuid()));
        pin = format!(" and l.id <= ${}", binds.len() + 1);
    }
    let sql = format!(
        "select l.id from lead as l where {where_sql}{pin} order by l.id limit {}",
        limit.clamp(1, 1_000_000)
    );
    let statement =
        sqlx::query_as::<_, (LeadId,)>(sqlx::AssertSqlSafe(sql)).bind(workspace.as_uuid());
    let rows = bind_query_as(statement, &binds).fetch_all(conn).await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Leads whose recycle window expired, for the sweeper.
pub async fn expired_recyclables(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<LeadId>, DbError> {
    let rows: Vec<(LeadId,)> = sqlx::query_as(
        "select id from lead \
          where workspace_id = $1 and deleted_at is not null and erased_at is null \
            and recoverable_until is not null and recoverable_until < $2 \
          order by recoverable_until limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 10_000))
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Counts by verification status, for a list's stats panel and the import
/// preflight. Exact — this is a small grouped aggregate, not a scan.
pub async fn counts_by_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list: Option<LeadListId>,
) -> Result<Vec<(String, i64)>, DbError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "select email_status, count(*) from lead \
          where workspace_id = $1 and deleted_at is null \
            and ($2::uuid is null or list_ids @> array[$2]::uuid[]) \
          group by email_status order by email_status",
    )
    .bind(workspace.as_uuid())
    .bind(list.map(|id| id.as_uuid()))
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation_lowercases_both_parts_and_keeps_the_display_form() {
        let email = normalize_email("  Jo.Silva@Example.COM ").expect("valid");
        assert_eq!(email.display, "Jo.Silva@Example.COM");
        assert_eq!(email.normalized, "jo.silva@example.com");
        assert_eq!(email.domain, "example.com");
        assert_eq!(email.sha256.len(), 32);
    }

    #[test]
    fn normalisation_does_not_strip_plus_tags_or_fold_dots() {
        // Gmail folds both; every other provider does not, and folding them
        // would merge two distinct mailboxes into one lead.
        let tagged = normalize_email("jo+news@example.com").expect("valid");
        let plain = normalize_email("jo@example.com").expect("valid");
        assert_ne!(tagged.normalized, plain.normalized);

        let dotted = normalize_email("j.o@example.com").expect("valid");
        assert_ne!(dotted.normalized, plain.normalized);
    }

    #[test]
    fn normalisation_punycodes_an_internationalised_domain() {
        let email = normalize_email("jo@bücher.example").expect("valid");
        assert_eq!(email.normalized, "jo@xn--bcher-kva.example");
    }

    #[test]
    fn every_rejection_names_a_reason() {
        for (input, expected) in [
            ("", EmailProblem::Empty),
            ("   ", EmailProblem::Empty),
            ("no-at-sign", EmailProblem::NoDomain),
            ("@example.com", EmailProblem::NoLocalPart),
            ("jo@", EmailProblem::NoDomain),
            ("jo doe@example.com", EmailProblem::IllegalLocalPart),
            ("jo@localhost", EmailProblem::IllegalDomain),
        ] {
            assert_eq!(normalize_email(input), Err(expected), "for {input:?}");
        }
        let long = format!("{}@example.com", "a".repeat(250));
        assert_eq!(normalize_email(&long), Err(EmailProblem::TooLong));
        assert_eq!(EmailProblem::Empty.drop_reason_code(), "EMAIL_SYNTAX");
    }

    #[test]
    fn the_hash_is_over_the_normalised_form_so_case_cannot_evade_suppression() {
        let upper = normalize_email("JO@EXAMPLE.COM").expect("valid");
        let lower = normalize_email("jo@example.com").expect("valid");
        assert_eq!(upper.sha256, lower.sha256);
    }

    #[test]
    fn registrable_domain_handles_the_multi_label_suffixes_that_actually_appear() {
        assert_eq!(
            registrable_domain("mail.target.com").as_deref(),
            Some("target.com")
        );
        assert_eq!(
            registrable_domain("target.com").as_deref(),
            Some("target.com")
        );
        assert_eq!(
            registrable_domain("careers.target.co.uk").as_deref(),
            Some("target.co.uk")
        );
        assert_eq!(registrable_domain("localhost"), None);
    }

    #[test]
    fn a_website_column_becomes_a_company_domain() {
        assert_eq!(
            host_of_website("https://www.target.com/careers?x=1").as_deref(),
            Some("target.com")
        );
        assert_eq!(host_of_website("target.com").as_deref(), Some("target.com"));
        assert_eq!(host_of_website("not a url"), None);
    }

    #[test]
    fn identity_key_prefers_the_urn_and_falls_back_to_name_and_domain() {
        assert_eq!(
            identity_key(
                Some("urn:li:person:ABC"),
                Some("Jo Silva"),
                Some("target.com")
            )
            .as_deref(),
            Some("urn:li:person:abc")
        );
        assert_eq!(
            identity_key(None, Some("  Jo   Silva "), Some("Target.com")).as_deref(),
            Some("jo silva|target.com")
        );
        assert_eq!(identity_key(None, Some("Jo Silva"), None), None);
    }

    #[test]
    fn a_cursor_round_trips_and_a_foreign_token_is_refused() {
        let cursor = LeadCursor {
            sort: SortKey::Email,
            order: SortOrder::Asc,
            value: Some("jo@example.com".to_owned()),
            id: LeadId::new(),
        };
        let token = cursor.to_token();
        assert_eq!(LeadCursor::parse(&token), Some(cursor));
        assert_eq!(LeadCursor::parse("not-a-cursor"), None);
    }

    #[test]
    fn the_grid_predicate_always_scopes_the_workspace_and_hides_the_recycle_bin() {
        let query = LeadQuery {
            limit: 50,
            ..LeadQuery::default()
        };
        let (sql, binds) = predicates(&query);
        assert!(sql.starts_with("l.workspace_id = $1"));
        assert!(sql.contains("l.deleted_at is null"));
        assert!(binds.is_empty());
    }

    #[test]
    fn filters_number_their_placeholders_in_order() {
        let query = LeadQuery {
            email_status: vec!["valid".to_owned()],
            q: Some("growth".to_owned()),
            limit: 50,
            ..LeadQuery::default()
        };
        let (sql, binds) = predicates(&query);
        assert!(sql.contains("l.email_status = any($2)"), "{sql}");
        assert!(sql.contains("l.search_text like $3"), "{sql}");
        assert_eq!(binds.len(), 2);
    }

    #[test]
    fn a_compiled_filter_tree_is_numbered_after_the_structured_filters() {
        let node: crate::repo::segment::FilterNode = serde_json::from_value(serde_json::json!({
            "field": "title", "op": "eq", "value": "Head of Growth"
        }))
        .expect("a filter");
        let query = LeadQuery {
            email_status: vec!["valid".to_owned()],
            filter: Some(crate::repo::segment::compile(&node).expect("compiles")),
            limit: 50,
            ..LeadQuery::default()
        };
        let (sql, binds) = predicates(&query);
        assert_eq!(binds.len(), 2);
        assert!(sql.contains("(l.title = $3::text)"), "{sql}");
    }

    #[test]
    fn write_mode_parses_exactly_the_schemas_vocabulary() {
        assert_eq!(WriteMode::parse("skip"), Some(WriteMode::Skip));
        assert_eq!(WriteMode::parse("fill_empty"), Some(WriteMode::FillEmpty));
        assert_eq!(
            WriteMode::parse("overwrite_mapped"),
            Some(WriteMode::OverwriteMapped)
        );
        assert_eq!(WriteMode::parse("allow_duplicate"), None);
    }

    #[test]
    fn fill_empty_lets_the_stored_value_win_and_overwrite_lets_the_new_one_win() {
        let (fill, _) = update_statement(WriteMode::FillEmpty);
        assert!(
            fill.contains("first_name = coalesce(first_name, $3)"),
            "{fill}"
        );
        assert!(fill.contains("custom = $21 || custom"), "{fill}");

        let (over, _) = update_statement(WriteMode::OverwriteMapped);
        assert!(
            over.contains("first_name = coalesce($3, first_name)"),
            "{over}"
        );
        assert!(over.contains("custom = custom || $21"), "{over}");

        // Neither mode may *assign* a protected field. Only the SET clause is
        // examined: `returning` legitimately names every column, including the
        // protected ones, because the caller needs the whole row back — reading
        // them is fine, writing them is not.
        for sql in [&fill, &over] {
            let set_clause = sql.split(" where ").next().unwrap_or(sql);
            assert!(!set_clause.contains("email_status"), "{set_clause}");
            assert!(!set_clause.contains("label_id"), "{set_clause}");
            assert!(!set_clause.contains("owner_user_id"), "{set_clause}");
            assert!(!set_clause.contains("consent_basis"), "{set_clause}");
        }
    }

    #[test]
    fn the_update_statement_binds_every_updatable_column_exactly_once() {
        let (sql, id_slot) = update_statement(WriteMode::FillEmpty);
        // 2 fixed ($1 workspace, $2 now) + columns + employee_count + custom + id
        assert_eq!(id_slot, UPDATABLE_COLUMNS.len() + 5);
        for column in UPDATABLE_COLUMNS {
            assert_eq!(sql.matches(&format!("{column} = coalesce")).count(), 1);
        }
    }

    #[test]
    fn every_sort_key_names_the_index_that_serves_it() {
        for sort in [
            SortKey::CreatedAt,
            SortKey::Email,
            SortKey::CompanyName,
            SortKey::LastContactedAt,
        ] {
            assert!(sort.index_name().starts_with("lead_grid_"));
            assert!(!sort.column().is_empty());
            assert_eq!(SortKey::parse(sort.index_name()), None);
        }
        assert_eq!(SortKey::parse("email"), Some(SortKey::Email));
        assert_eq!(SortOrder::parse("asc"), Some(SortOrder::Asc));
        assert_eq!(SortOrder::parse("sideways"), None);
    }
}
