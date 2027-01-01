//! CSV and API import with reconciliation — **the balance sheet that must
//! balance before anything is written.**
//!
//! # The binding rule
//!
//! No number shrinks without a named, clickable, recoverable reason. When 25
//! imported rows become 20 usable leads, the five are named, the reason is
//! given, and they can be recovered. The competitor reports the shortfall only
//! as a smaller number afterwards; this module computes it *before* the write
//! commits.
//!
//! Three parts, three pieces of code:
//!
//! 1. **Named.** [`plan_rows`] returns a [`RowPlan`] per row, and every drop
//!    carries a code from the closed, seeded `drop_reason` catalogue. There is
//!    no anonymous branch — the type has nowhere to put one.
//! 2. **Computable before the write.** [`Reconciliation::from_plans`] is a pure
//!    function over the plans. It runs in the `reconciling` state, which the
//!    schema forbids from writing to `lead`, and its output is what the
//!    operator confirms. [`Reconciliation::balances`] is checked before the
//!    sheet is stored, and the database re-checks the same arithmetic with two
//!    CHECK constraints.
//! 3. **Clickable and recoverable.** Every plan is written back onto its
//!    `import_row`, so a bucket is an index read, a policy flip re-runs exactly
//!    the rows it dropped, and the rejects file ([`rejects_csv`]) carries every
//!    original column byte-for-byte plus the underscore columns that
//!    auto-ignore on re-import.
//!
//! # Two passes, one handler
//!
//! `reconcile` plans every staged row and writes the projected sheet. `apply`
//! runs only after an operator confirms, plans again against *current* state,
//! and writes leads. Planning twice is deliberate: the guarantee is "balanced
//! at the moment it was computed", and the second pass is what produces the
//! reconciliation-vs-execution delta instead of an absolute that a concurrent
//! import could quietly break.
//!
//! # Policy numbers
//!
//! Every threshold here — the recency window, the chunk size, the revert
//! window — is a constant with a default this product chose and nothing
//! measured. They are configurable and none of them is a claim.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use tp_db::repo::import_batch::{
    self, BatchCounts, BatchState, ImportRowRecord, Phase, ReconciliationLine, RowVerdict,
    StagedRow,
};
use tp_db::repo::lead::{
    self, LeadIdentity, LeadInput, WriteMode, host_of_website, identity_key, normalize_email,
    registrable_domain,
};
use tp_db::repo::{lead_list, suppression};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{ImportBatchId, LeadId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::entitlement::{Allowance, enforce};
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::services::billing::{BillingError, BillingService};

/// The job kind this handler claims.
pub const JOB_KIND: &str = "lead_import";

/// The `drop_reason` code for a row the plan's contact ceiling refused.
///
/// Seeded by `0196_import_plan_limit_drop_reason.sql`. `is_recoverable` is true
/// and `is_policy_choice` is false: the rows are in the rejects file and land on
/// the next import after an upgrade, but no toggle on the reconciliation screen
/// can wave the ceiling through.
pub const PLAN_LIMIT_CODE: &str = "PLAN_LIMIT";

/// How many staged rows are planned and written per transaction.
///
/// Small enough that one chunk's locks are short, large enough that a million
/// rows is a few thousand round trips. Our choice, not a measurement.
pub const CHUNK_ROWS: i64 = 500;

/// The default contact-recency window, in days.
///
/// Our policy default, unmeasured, and scoped exactly as design-ux-flows
/// §2.6.3 requires: it applies **only** to rows that would create a new lead,
/// never to rows that merely fill fields on a lead already being worked.
pub const DEFAULT_RECENCY_WINDOW_DAYS: i64 = 90;

/// How long an applied batch stays revertible. Matches the lead recycle bin,
/// because reverting an import is exactly a bulk recycle.
pub const DEFAULT_REVERT_WINDOW_DAYS: i64 = 30;

// ─────────────────────────────────────────────────────────────────────────────
// Mapping
// ─────────────────────────────────────────────────────────────────────────────

/// Where one source column goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A named column on `lead`.
    Field(&'static str),
    /// A key inside `lead.custom`.
    Custom(String),
    /// Deliberately not imported.
    Ignore,
}

/// The `lead` fields a source column may be mapped to. A closed list.
pub const MAPPABLE_FIELDS: &[&str] = &[
    "email",
    "first_name",
    "last_name",
    "full_name",
    "title",
    "seniority",
    "department",
    "phone",
    "linkedin_url",
    "company_name",
    "company_domain",
    "website",
    "industry",
    "employee_count",
    "city",
    "state",
    "country",
    "timezone",
];

/// Parse one value from the stored `import_batch.mapping` object.
#[must_use]
pub fn parse_target(value: &str) -> Target {
    let value = value.trim();
    if value.is_empty() || value == "-" || value.eq_ignore_ascii_case("ignore") {
        return Target::Ignore;
    }
    if let Some(key) = value.strip_prefix("custom_fields.") {
        return Target::Custom(key.to_lowercase());
    }
    MAPPABLE_FIELDS
        .iter()
        .find(|field| **field == value)
        .map_or_else(|| Target::Custom(slug(value)), |field| Target::Field(field))
}

/// Turn a header into a legal `custom_field.key`.
///
/// The shape is `custom_field_key_shape_chk`'s: lowercase, starts with a
/// letter, letters/digits/underscore, at most 64 characters.
#[must_use]
pub fn slug(header: &str) -> String {
    let mut out = String::with_capacity(header.len());
    for ch in header.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    let with_letter = if trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
    {
        trimmed
    } else {
        format!("f_{trimmed}")
    };
    with_letter.chars().take(64).collect()
}

/// Header synonyms, for the auto-mapping the import screen shows as a
/// suggestion the operator can override.
const HEADER_SYNONYMS: &[(&str, &str)] = &[
    ("email", "email"),
    ("emailaddress", "email"),
    ("workemail", "email"),
    ("mail", "email"),
    ("firstname", "first_name"),
    ("first", "first_name"),
    ("givenname", "first_name"),
    ("fname", "first_name"),
    ("lastname", "last_name"),
    ("last", "last_name"),
    ("surname", "last_name"),
    ("familyname", "last_name"),
    ("lname", "last_name"),
    ("fullname", "full_name"),
    ("name", "full_name"),
    ("title", "title"),
    ("jobtitle", "title"),
    ("position", "title"),
    ("role", "title"),
    ("seniority", "seniority"),
    ("department", "department"),
    ("phone", "phone"),
    ("phonenumber", "phone"),
    ("mobile", "phone"),
    ("telephone", "phone"),
    ("linkedin", "linkedin_url"),
    ("linkedinurl", "linkedin_url"),
    ("linkedinprofile", "linkedin_url"),
    ("company", "company_name"),
    ("companyname", "company_name"),
    ("organisation", "company_name"),
    ("organization", "company_name"),
    ("account", "company_name"),
    ("companydomain", "company_domain"),
    ("domain", "company_domain"),
    ("website", "website"),
    ("url", "website"),
    ("companywebsite", "website"),
    ("industry", "industry"),
    ("sector", "industry"),
    ("employees", "employee_count"),
    ("employeecount", "employee_count"),
    ("headcount", "employee_count"),
    ("companysize", "employee_count"),
    ("city", "city"),
    ("town", "city"),
    ("state", "state"),
    ("region", "state"),
    ("province", "state"),
    ("country", "country"),
    ("countrycode", "country"),
    ("timezone", "timezone"),
    ("tz", "timezone"),
];

/// Suggest a mapping for a header row.
///
/// A suggestion, never an application: the import screen renders it as an
/// editable control, because a wrong auto-map nobody saw is how a whole column
/// lands in the wrong field. A second column claiming a field already taken
/// becomes a custom field rather than overwriting the first.
#[must_use]
pub fn suggest_mapping(headers: &[String]) -> BTreeMap<String, String> {
    let mut mapping = BTreeMap::new();
    let mut used: BTreeSet<&'static str> = BTreeSet::new();
    for header in headers {
        let key: String = header
            .trim()
            .to_lowercase()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let matched = HEADER_SYNONYMS
            .iter()
            .find(|(synonym, _)| *synonym == key)
            .map(|(_, field)| *field)
            .filter(|field| !used.contains(field));
        match matched {
            Some(field) => {
                used.insert(field);
                mapping.insert(header.clone(), field.to_owned());
            }
            None => {
                mapping.insert(header.clone(), format!("custom_fields.{}", slug(header)));
            }
        }
    }
    mapping
}

/// The delimiter a CSV most likely uses.
///
/// A mis-detected delimiter is the single most common reason a whole file
/// lands in one column, which is why the result is stored on the batch and
/// rendered as an editable control rather than applied invisibly.
#[must_use]
pub fn detect_delimiter(sample: &str) -> u8 {
    const CANDIDATES: [u8; 4] = *b",;\t|";
    let lines: Vec<&str> = sample.lines().take(10).filter(|l| !l.is_empty()).collect();
    let mut best = (b',', 0_usize, usize::MAX);
    for candidate in CANDIDATES {
        let counts: Vec<usize> = lines
            .iter()
            .map(|line| line.bytes().filter(|byte| *byte == candidate).count())
            .collect();
        let Some(first) = counts.first().copied() else {
            continue;
        };
        if first == 0 {
            continue;
        }
        let spread = counts
            .iter()
            .map(|count| count.abs_diff(first))
            .max()
            .unwrap_or(0);
        if spread < best.2 || (spread == best.2 && first > best.1) {
            best = (candidate, first, spread);
        }
    }
    best.0
}

/// One source row, already mapped.
#[derive(Debug, Clone)]
pub struct MappedRow {
    /// 1-based line number in the source.
    pub row_number: i64,
    /// The row exactly as read.
    pub raw: BTreeMap<String, String>,
    /// Mapped values, keyed by `lead` field name.
    pub values: BTreeMap<String, String>,
    /// Custom field values.
    pub custom: BTreeMap<String, String>,
}

/// Apply a mapping to one raw row.
#[must_use]
pub fn map_row(
    row_number: i64,
    raw: &BTreeMap<String, String>,
    mapping: &BTreeMap<String, String>,
) -> MappedRow {
    let mut values = BTreeMap::new();
    let mut custom = BTreeMap::new();
    for (column, value) in raw {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        // A column the mapping does not mention becomes a custom field, so no
        // supplied data is ever silently discarded.
        let target = mapping.get(column).map_or_else(
            || Target::Custom(slug(column)),
            |target| parse_target(target),
        );
        match target {
            Target::Field(field) => {
                values.insert(field.to_owned(), value.to_owned());
            }
            Target::Custom(key) => {
                custom.insert(key, value.to_owned());
            }
            Target::Ignore => {}
        }
    }
    MappedRow {
        row_number,
        raw: raw.clone(),
        values,
        custom,
    }
}

/// Why a row cannot become a lead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowRefusal {
    /// A code from the seeded `drop_reason` catalogue.
    pub reason_code: &'static str,
    /// Detail beside the code. Free text lives here, never in the code.
    pub detail: Option<String>,
    /// A one-click repair suggestion, when there is one.
    pub suggested_fix: Option<String>,
}

/// Turn a mapped row into a [`LeadInput`], or name why it cannot become one.
///
/// The `Err` side is a `drop_reason` code — this is the first place the binding
/// rule bites, and the signature is what makes an anonymous failure
/// unrepresentable.
pub fn to_input(
    row: &MappedRow,
    source_kind: &str,
    batch: Option<ImportBatchId>,
) -> Result<LeadInput, RowRefusal> {
    let mut input = LeadInput::new(source_kind);
    input.created_by_import_batch_id = batch;

    if let Some(raw_email) = row.values.get("email") {
        match normalize_email(raw_email) {
            Ok(email) => input.email = Some(email),
            Err(problem) => {
                return Err(RowRefusal {
                    reason_code: problem.drop_reason_code(),
                    detail: Some(problem.to_string()),
                    suggested_fix: suggest_email_fix(raw_email),
                });
            }
        }
    }

    input.first_name = row.values.get("first_name").cloned();
    input.last_name = row.values.get("last_name").cloned();
    input.full_name = row.values.get("full_name").cloned();
    if input.full_name.is_none()
        && let (Some(first), Some(last)) = (&input.first_name, &input.last_name)
    {
        input.full_name = Some(format!("{first} {last}"));
    }
    input.title = row.values.get("title").cloned();
    input.seniority = row.values.get("seniority").cloned();
    input.department = row.values.get("department").cloned();
    input.phone = row.values.get("phone").cloned();
    input.linkedin_url = row.values.get("linkedin_url").cloned();
    input.company_name = row.values.get("company_name").cloned();
    input.website = row.values.get("website").cloned();
    input.industry = row.values.get("industry").cloned();
    input.city = row.values.get("city").cloned();
    input.state = row.values.get("state").cloned();
    input.country = row
        .values
        .get("country")
        .map(|value| value.trim().to_uppercase())
        .filter(|value| value.len() == 2 && value.chars().all(|c| c.is_ascii_uppercase()));
    input.timezone_tz = row.values.get("timezone").cloned();
    if input.timezone_tz.is_some() {
        input.timezone_source = Some("explicit".to_owned());
    }
    input.employee_count = row
        .values
        .get("employee_count")
        .and_then(|value| value.replace([',', ' ', '+'], "").parse::<i32>().ok())
        .filter(|count| *count >= 0);

    // `company_domain` is derived when the source did not supply one: it drives
    // company-level suppression and the per-company daily ceiling, so leaving
    // it null silently weakens both.
    input.company_domain = row
        .values
        .get("company_domain")
        .and_then(|value| registrable_domain(value))
        .or_else(|| {
            row.values
                .get("website")
                .and_then(|url| host_of_website(url))
        })
        .or_else(|| {
            input
                .email
                .as_ref()
                .and_then(|email| registrable_domain(&email.domain))
        });

    input.identity_key = identity_key(
        input.linkedin_urn.as_deref(),
        input.full_name.as_deref(),
        input.company_domain.as_deref(),
    );

    for (key, value) in &row.custom {
        input
            .custom
            .insert(key.clone(), serde_json::Value::String(value.clone()));
    }

    if input.email.is_none() && input.identity_key.is_none() {
        return Err(RowRefusal {
            reason_code: "MISSING_REQUIRED",
            detail: Some(
                "the row has no address, and no find.email chain is configured to derive one"
                    .to_owned(),
            ),
            suggested_fix: None,
        });
    }
    Ok(input)
}

/// A one-click fix for the failures that have an obvious one.
fn suggest_email_fix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("mailto:") {
        return Some("Strip `mailto:`".to_owned());
    }
    if trimmed.contains(',') || trimmed.contains(';') {
        return Some("Split the multiple addresses in this cell into separate rows".to_owned());
    }
    if trimmed.contains(' ') && trimmed.replace(' ', "").contains('@') {
        return Some("Remove the spaces inside the address".to_owned());
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return Some("Strip the angle brackets".to_owned());
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// Planning
// ─────────────────────────────────────────────────────────────────────────────

/// What to do about a lead that already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicatePolicy {
    /// Do not touch it, and say so.
    Skip,
    /// Fill only its empty fields. The default.
    FillEmpty,
    /// Overwrite every mapped field.
    OverwriteMapped,
    /// Create a second lead anyway.
    AllowDuplicate,
}

impl DuplicatePolicy {
    /// Parse `import_batch.dedupe_mode`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "skip" => Self::Skip,
            "fill_empty" => Self::FillEmpty,
            "overwrite_mapped" => Self::OverwriteMapped,
            "allow_duplicate" => Self::AllowDuplicate,
            _ => return None,
        })
    }

    /// The write mode this policy implies for an existing row.
    #[must_use]
    pub const fn write_mode(self) -> WriteMode {
        match self {
            Self::Skip | Self::AllowDuplicate => WriteMode::Skip,
            Self::FillEmpty => WriteMode::FillEmpty,
            Self::OverwriteMapped => WriteMode::OverwriteMapped,
        }
    }
}

/// The rules an import runs under.
///
/// Every flag is either an operator choice or a policy default this product
/// chose; none is measured, and each maps to a bucket the operator can flip in
/// the reconciliation.
#[derive(Debug, Clone)]
pub struct ImportRules {
    /// What to do about an existing lead.
    pub duplicate_policy: DuplicatePolicy,
    /// Role addresses (`info@`, `sales@`) — excluded by default, because
    /// shared mailboxes generate complaints more often than replies.
    pub exclude_role_addresses: bool,
    /// Disposable domains — excluded by default.
    pub exclude_disposable: bool,
    /// Contact-recency window. `None` disables the rule.
    pub recency_window_days: Option<i64>,
}

impl Default for ImportRules {
    fn default() -> Self {
        Self {
            duplicate_policy: DuplicatePolicy::FillEmpty,
            exclude_role_addresses: true,
            exclude_disposable: true,
            recency_window_days: Some(DEFAULT_RECENCY_WINDOW_DAYS),
        }
    }
}

impl ImportRules {
    /// Whether suppressed addresses are skipped.
    ///
    /// Always `true`, and there is deliberately no field to set. design-api.md
    /// §4.11.5: `skip_suppressed` "cannot be set `false`", and the count is
    /// surfaced deliberately, because a silent drop is how an operator ends up
    /// believing they imported a list they did not.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "design-api 4.11.5 as a type: there is deliberately no field to read, and the receiver keeps it a property of the rules so no call site can be tempted to bypass it"
    )]
    pub const fn skip_suppressed(&self) -> bool {
        true
    }

    /// Read the rules out of the stored `import_batch` columns, falling back to
    /// the defaults for anything absent.
    #[must_use]
    pub fn from_stored(dedupe_mode: &str, rules: &serde_json::Value) -> Self {
        let flag = |key: &str, fallback: bool| {
            rules
                .get(key)
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(fallback)
        };
        Self {
            duplicate_policy: DuplicatePolicy::parse(dedupe_mode)
                .unwrap_or(DuplicatePolicy::FillEmpty),
            exclude_role_addresses: flag("exclude_role_addresses", true),
            exclude_disposable: flag("exclude_disposable", true),
            recency_window_days: match rules.get("recency_window_days") {
                Some(serde_json::Value::Null) => None,
                Some(value) => value.as_i64().or(Some(DEFAULT_RECENCY_WINDOW_DAYS)),
                None => Some(DEFAULT_RECENCY_WINDOW_DAYS),
            },
        }
    }
}

/// What the planner knows about the world outside this file.
///
/// Everything here is fetched once per chunk and handed in, which is what makes
/// [`plan_rows`] a pure function a test can drive without a database.
#[derive(Debug, Default)]
pub struct PlanContext {
    /// Identity → the lead that already carries it.
    pub existing: HashMap<LeadIdentity, ExistingLead>,
    /// Row key (the row number, as text) → the suppression that applies.
    pub suppressed: HashMap<String, suppression::Hit>,
    /// Registrable domains on the shipped or operator disposable list.
    pub disposable_domains: BTreeSet<String>,
    /// Local parts treated as role addresses.
    pub role_locals: BTreeSet<String>,
    /// Now, from the clock. Never `Utc::now()`.
    pub now: DateTime<Utc>,
}

/// The bits of an existing lead the planner needs.
#[derive(Debug, Clone)]
pub struct ExistingLead {
    /// Which lead.
    pub id: LeadId,
    /// When it was last contacted.
    pub last_contacted_at: Option<DateTime<Utc>>,
    /// Whether a live campaign is sequencing it.
    pub in_active_campaign: bool,
    /// Whether it is already suppressed.
    pub suppressed: bool,
}

/// What the planner decided about one row.
#[derive(Debug, Clone)]
pub enum RowPlan {
    /// Create a new lead.
    Create {
        /// The row.
        row_number: i64,
        /// What to write.
        input: Box<LeadInput>,
    },
    /// Update an existing lead.
    Update {
        /// The row.
        row_number: i64,
        /// Which lead.
        lead_id: LeadId,
        /// What to write.
        input: Box<LeadInput>,
        /// How.
        mode: WriteMode,
    },
    /// Drop it, by name.
    Drop {
        /// The row.
        row_number: i64,
        /// The `drop_reason` code.
        reason_code: &'static str,
        /// Detail.
        detail: Option<String>,
        /// A one-click fix.
        suggested_fix: Option<String>,
        /// The lead it collided with, when it collided with one — this is what
        /// makes a `DUPLICATE_EXISTING` row clickable.
        existing_lead_id: Option<LeadId>,
    },
}

impl RowPlan {
    /// Which row this is about.
    #[must_use]
    pub const fn row_number(&self) -> i64 {
        match self {
            Self::Create { row_number, .. }
            | Self::Update { row_number, .. }
            | Self::Drop { row_number, .. } => *row_number,
        }
    }

    /// The `drop_reason` code, when this is a drop.
    #[must_use]
    pub const fn reason_code(&self) -> Option<&'static str> {
        match self {
            Self::Drop { reason_code, .. } => Some(*reason_code),
            _ => None,
        }
    }

    /// The ledger verdict for this plan.
    #[must_use]
    pub fn verdict(&self) -> RowVerdict {
        match self {
            Self::Create { row_number, .. } => RowVerdict {
                row_number: *row_number,
                outcome: "created".to_owned(),
                reason_code: None,
                reason_detail: None,
                suggested_fix: None,
                lead_id: None,
                existing_lead_id: None,
            },
            Self::Update {
                row_number,
                lead_id,
                ..
            } => RowVerdict {
                row_number: *row_number,
                outcome: "updated".to_owned(),
                reason_code: None,
                reason_detail: None,
                suggested_fix: None,
                lead_id: Some(*lead_id),
                existing_lead_id: Some(*lead_id),
            },
            Self::Drop {
                row_number,
                reason_code,
                detail,
                suggested_fix,
                existing_lead_id,
            } => RowVerdict {
                row_number: *row_number,
                outcome: "dropped".to_owned(),
                reason_code: Some((*reason_code).to_owned()),
                reason_detail: detail.clone(),
                suggested_fix: suggested_fix.clone(),
                lead_id: None,
                existing_lead_id: *existing_lead_id,
            },
        }
    }
}

/// Plan a chunk of rows.
///
/// Pure. Everything it needs about the database arrived in [`PlanContext`],
/// which is what lets the reconciliation be computed before the write and
/// tested without one.
///
/// The order is stated because it decides which reason an operator sees:
/// parse → identity → duplicate-in-file → suppression → duplicate-existing →
/// policy. Suppression sits **above** every bucket an operator can flip, so a
/// suppressed role address reports as suppressed and cannot be re-included by
/// flipping `ROLE_ADDRESS` back on.
#[must_use]
pub fn plan_rows(
    rows: &[MappedRow],
    context: &PlanContext,
    rules: &ImportRules,
    source_kind: &str,
    batch: Option<ImportBatchId>,
) -> Vec<RowPlan> {
    let mut seen: BTreeSet<LeadIdentity> = BTreeSet::new();
    let mut plans = Vec::with_capacity(rows.len());

    for row in rows {
        let input = match to_input(row, source_kind, batch) {
            Ok(input) => input,
            Err(refusal) => {
                plans.push(RowPlan::Drop {
                    row_number: row.row_number,
                    reason_code: refusal.reason_code,
                    detail: refusal.detail,
                    suggested_fix: refusal.suggested_fix,
                    existing_lead_id: None,
                });
                continue;
            }
        };

        let Some(identity) = input.identity() else {
            plans.push(RowPlan::Drop {
                row_number: row.row_number,
                reason_code: "MISSING_REQUIRED",
                detail: Some("the row carries no usable identity".to_owned()),
                suggested_fix: None,
                existing_lead_id: None,
            });
            continue;
        };

        if !seen.insert(identity.clone()) {
            plans.push(RowPlan::Drop {
                row_number: row.row_number,
                reason_code: "DUPLICATE_IN_FILE",
                detail: Some("an earlier row in this file has the same identity".to_owned()),
                suggested_fix: None,
                existing_lead_id: None,
            });
            continue;
        }

        let existing = context.existing.get(&identity).cloned();

        // Suppression outranks everything below it, and applies to new and
        // existing rows alike: an address on the list must not reach a campaign
        // through the back door of a field update.
        if rules.skip_suppressed()
            && let Some(hit) = context.suppressed.get(&row.row_number.to_string())
        {
            plans.push(RowPlan::Drop {
                row_number: row.row_number,
                reason_code: hit.drop_reason_code,
                detail: Some(suppression_detail(hit)),
                suggested_fix: None,
                existing_lead_id: existing.as_ref().map(|lead| lead.id),
            });
            continue;
        }

        if let Some(found) = &existing {
            match rules.duplicate_policy {
                DuplicatePolicy::Skip => {
                    plans.push(RowPlan::Drop {
                        row_number: row.row_number,
                        reason_code: "DUPLICATE_EXISTING",
                        detail: Some(
                            "a lead with this identity already exists and the duplicate policy \
                             is skip"
                                .to_owned(),
                        ),
                        suggested_fix: None,
                        existing_lead_id: Some(found.id),
                    });
                    continue;
                }
                DuplicatePolicy::AllowDuplicate => {}
                DuplicatePolicy::FillEmpty | DuplicatePolicy::OverwriteMapped => {
                    plans.push(RowPlan::Update {
                        row_number: row.row_number,
                        lead_id: found.id,
                        input: Box::new(input),
                        mode: rules.duplicate_policy.write_mode(),
                    });
                    continue;
                }
            }
        }

        // Everything from here would create a new lead, which is the only scope
        // the policy buckets apply to.
        if let Some(refusal) = policy_refusal(&input, context, rules, existing.as_ref()) {
            plans.push(RowPlan::Drop {
                row_number: row.row_number,
                reason_code: refusal.reason_code,
                detail: refusal.detail,
                suggested_fix: refusal.suggested_fix,
                existing_lead_id: existing.as_ref().map(|lead| lead.id),
            });
            continue;
        }

        plans.push(RowPlan::Create {
            row_number: row.row_number,
            input: Box::new(input),
        });
    }
    plans
}

fn suppression_detail(hit: &suppression::Hit) -> String {
    let scope = if hit.instance_level {
        "instance"
    } else {
        "workspace"
    };
    match &hit.value {
        Some(value) => format!(
            "{scope} suppression on {} `{value}` ({})",
            hit.entry_type, hit.reason
        ),
        None => format!("{scope} suppression ({})", hit.reason),
    }
}

/// The policy buckets, which apply only to rows that would create a lead.
fn policy_refusal(
    input: &LeadInput,
    context: &PlanContext,
    rules: &ImportRules,
    existing: Option<&ExistingLead>,
) -> Option<RowRefusal> {
    let email = input.email.as_ref()?;
    let (local, domain) = email.normalized.rsplit_once('@')?;

    if rules.exclude_role_addresses {
        let base = local.split('+').next().unwrap_or(local);
        if context.role_locals.contains(base) {
            return Some(RowRefusal {
                reason_code: "ROLE_ADDRESS",
                detail: Some(format!(
                    "`{base}@` is a shared mailbox; these generate complaints more often than \
                     replies"
                )),
                suggested_fix: None,
            });
        }
    }

    if rules.exclude_disposable
        && let Some(registrable) = registrable_domain(domain)
        && context.disposable_domains.contains(&registrable)
    {
        return Some(RowRefusal {
            reason_code: "DISPOSABLE_DOMAIN",
            detail: Some(format!("`{registrable}` is on the disposable-domain list")),
            suggested_fix: None,
        });
    }

    // Recency reaches this point only for a row that will create a lead —
    // under `allow_duplicate`, or when the match is a lead this import is not
    // updating. A row that merely fills fields on a lead already being worked
    // returned as an `Update` before this function ran, which is design-ux-flows
    // §2.6.3's scoping fix: without it, re-importing an updated export drops
    // exactly the rows it was meant to update, and the sheet balances
    // perfectly while doing the opposite of what the operator asked for.
    if let Some(days) = rules.recency_window_days
        && let Some(found) = existing
        && let Some(last) = found.last_contacted_at
        && context.now.signed_duration_since(last) < Duration::days(days)
    {
        return Some(RowRefusal {
            reason_code: "SUPPRESSED_RECENT_CONTACT",
            detail: Some(format!(
                "this address was contacted within the last {days} days"
            )),
            suggested_fix: None,
        });
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// The balance sheet
// ─────────────────────────────────────────────────────────────────────────────

/// One named bucket of the reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropBucket {
    /// The `drop_reason` code.
    pub reason_code: &'static str,
    /// How many rows.
    pub count: i64,
}

/// The balance sheet, computed from plans and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reconciliation {
    /// Rows in the file.
    pub rows_in_file: i64,
    /// Rows the parser understood.
    pub rows_parsed: i64,
    /// Rows it could not.
    pub rows_unparseable: i64,
    /// Rows that will create a lead.
    pub will_create: i64,
    /// Rows that will update one.
    pub will_update: i64,
    /// Rows dropped, by reason.
    pub dropped: Vec<DropBucket>,
    /// Whether the counts are sampled rather than complete.
    pub is_estimate: bool,
    /// How many rows were examined.
    pub scanned_rows: i64,
}

impl Reconciliation {
    /// Build one from a set of plans.
    ///
    /// `rows_in_file` and `rows_unparseable` come from the staging pass, which
    /// counted the lines the parser could not turn into a row at all; the plans
    /// cover everything that got as far as being a row.
    #[must_use]
    pub fn from_plans(plans: &[RowPlan], rows_in_file: i64, rows_unparseable: i64) -> Self {
        let mut buckets: BTreeMap<&'static str, i64> = BTreeMap::new();
        let mut will_create = 0_i64;
        let mut will_update = 0_i64;
        for plan in plans {
            match plan {
                RowPlan::Create { .. } => will_create += 1,
                RowPlan::Update { .. } => will_update += 1,
                RowPlan::Drop { reason_code, .. } => {
                    *buckets.entry(reason_code).or_default() += 1;
                }
            }
        }
        let parsed = i64::try_from(plans.len()).unwrap_or(i64::MAX);
        Self {
            rows_in_file,
            rows_parsed: parsed,
            rows_unparseable,
            will_create,
            will_update,
            dropped: buckets
                .into_iter()
                .map(|(reason_code, count)| DropBucket { reason_code, count })
                .collect(),
            is_estimate: false,
            scanned_rows: parsed + rows_unparseable,
        }
    }

    /// Total rows dropped.
    #[must_use]
    pub fn total_dropped(&self) -> i64 {
        self.dropped.iter().map(|bucket| bucket.count).sum()
    }

    /// How many leads the operator actually ends up with.
    #[must_use]
    pub const fn will_import(&self) -> i64 {
        self.will_create + self.will_update
    }

    /// **Does the sheet balance?**
    ///
    /// Checked before the sheet is stored, and again by the database's own
    /// CHECK constraints. A sheet that does not balance is a planner bug, and
    /// it must never reach an operator as a set of plausible numbers.
    #[must_use]
    pub fn balances(&self) -> bool {
        self.rows_parsed + self.rows_unparseable == self.rows_in_file
            && self.will_create + self.will_update + self.total_dropped() == self.rows_parsed
    }

    /// The totals in the shape the batch row stores.
    #[must_use]
    pub fn batch_counts(&self) -> BatchCounts {
        BatchCounts {
            rows_in_file: self.rows_in_file,
            rows_parsed: self.rows_parsed,
            rows_unparseable: self.rows_unparseable,
            rows_created: self.will_create,
            rows_updated: self.will_update,
            rows_dropped: self.total_dropped(),
            rows_recovered_from_parent: 0,
            scanned_rows: self.scanned_rows,
        }
    }

    /// Render as balance-sheet lines, in the order design-ux-flows §2.6.4
    /// prints them.
    ///
    /// `catalogue` is the seeded `drop_reason` table, so the labels, the
    /// explanations and the "is this flippable" flag come from the database
    /// rather than from strings in this file.
    #[must_use]
    pub fn lines(&self, catalogue: &BTreeMap<String, DropReasonMeta>) -> Vec<ReconciliationLine> {
        let estimate = self.is_estimate;
        let scanned = Some(self.scanned_rows);
        let denominator = Some(self.rows_in_file);
        let plain = |section: &str, label: &str, count: i64, order: i32| ReconciliationLine {
            section: section.to_owned(),
            reason_code: None,
            label: label.to_owned(),
            row_count: count,
            is_policy_choice: false,
            is_included: true,
            count_is_estimate: estimate,
            scanned_rows: scanned,
            denominator_rows: denominator,
            cost_amount: None,
            cost_currency: None,
            cost_source: None,
            cached_units: None,
            billable_units: None,
            display_order: order,
        };

        let mut lines = Vec::with_capacity(self.dropped.len() + 5);
        lines.push(plain("rows_in_file", "Rows in file", self.rows_in_file, 10));
        lines.push(plain("candidates", "Candidates", self.rows_parsed, 20));
        lines.push(plain("created", "New leads", self.will_create, 30));
        lines.push(plain(
            "updated",
            "Existing leads updated",
            self.will_update,
            40,
        ));

        for (index, bucket) in self.dropped.iter().enumerate() {
            let meta = catalogue.get(bucket.reason_code);
            lines.push(ReconciliationLine {
                section: "dropped".to_owned(),
                reason_code: Some(bucket.reason_code.to_owned()),
                label: meta
                    .map_or_else(|| bucket.reason_code.to_owned(), |meta| meta.label.clone()),
                row_count: bucket.count,
                is_policy_choice: meta.is_some_and(|meta| meta.is_policy_choice),
                is_included: false,
                count_is_estimate: estimate,
                scanned_rows: scanned,
                denominator_rows: denominator,
                cost_amount: None,
                cost_currency: None,
                cost_source: None,
                cached_units: None,
                billable_units: None,
                display_order: 100_i32.saturating_add(i32::try_from(index).unwrap_or(0)),
            });
        }

        lines.push(plain("will_import", "Will import", self.will_import(), 900));
        lines
    }

    /// Merge another chunk's sheet into this one.
    pub fn absorb(&mut self, other: &Self) {
        self.rows_in_file += other.rows_in_file;
        self.rows_parsed += other.rows_parsed;
        self.rows_unparseable += other.rows_unparseable;
        self.will_create += other.will_create;
        self.will_update += other.will_update;
        self.scanned_rows += other.scanned_rows;
        for bucket in &other.dropped {
            match self
                .dropped
                .iter_mut()
                .find(|existing| existing.reason_code == bucket.reason_code)
            {
                Some(existing) => existing.count += bucket.count,
                None => self.dropped.push(bucket.clone()),
            }
        }
        self.dropped
            .sort_by(|a, b| a.reason_code.cmp(b.reason_code));
    }

    /// The difference between what was projected and what actually happened.
    ///
    /// The post-write honesty check: a verification loss that lands after the
    /// import still shows up as a named, attributable drop rather than as a
    /// number that quietly got smaller.
    #[must_use]
    pub fn delta_against(&self, resolved: &Self) -> Vec<DropBucket> {
        let mut deltas = Vec::new();
        for bucket in &resolved.dropped {
            let projected = self
                .dropped
                .iter()
                .find(|line| line.reason_code == bucket.reason_code)
                .map_or(0, |line| line.count);
            if bucket.count != projected {
                deltas.push(DropBucket {
                    reason_code: bucket.reason_code,
                    count: bucket.count - projected,
                });
            }
        }
        for bucket in &self.dropped {
            if !resolved
                .dropped
                .iter()
                .any(|line| line.reason_code == bucket.reason_code)
            {
                deltas.push(DropBucket {
                    reason_code: bucket.reason_code,
                    count: -bucket.count,
                });
            }
        }
        deltas
    }
}

/// The catalogue entry a reconciliation line borrows its wording from.
#[derive(Debug, Clone)]
pub struct DropReasonMeta {
    /// The operator-facing label.
    pub label: String,
    /// The sentence shown beside the bucket.
    pub explanation: String,
    /// Whether an operator may flip it back on.
    pub is_policy_choice: bool,
    /// Whether rows dropped for this reason can be recovered from staging.
    pub is_recoverable: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// Staging and the rejects file
// ─────────────────────────────────────────────────────────────────────────────

/// The underscore columns the rejects file adds. They auto-ignore on
/// re-import, so an edited rejects file re-imports cleanly.
pub const REJECT_COLUMNS: &[&str] = &[
    "_row_number",
    "_reason_code",
    "_reason",
    "_suggested_fix",
    "_existing_lead_id",
    "_batch_id",
];

/// Render dropped rows as a CSV.
///
/// **Every original column, byte-for-byte**, in the order they appeared, plus
/// the underscore columns. This is a projection of `import_row.raw`, so it is
/// what was uploaded and not a re-serialisation of what we understood.
pub fn rejects_csv(
    header: &[String],
    rows: &[ImportRowRecord],
    catalogue: &BTreeMap<String, DropReasonMeta>,
    batch: ImportBatchId,
) -> Result<String, csv::Error> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let mut columns: Vec<String> = header.to_vec();
    columns.extend(REJECT_COLUMNS.iter().map(|name| (*name).to_owned()));
    writer.write_record(&columns)?;

    for row in rows {
        let raw = row.raw.as_ref().and_then(serde_json::Value::as_object);
        let mut record: Vec<String> = header
            .iter()
            .map(|column| {
                raw.and_then(|object| object.get(column))
                    .map(json_to_cell)
                    .unwrap_or_default()
            })
            .collect();
        let reason = row.reason_code.clone().unwrap_or_default();
        let explanation = catalogue
            .get(&reason)
            .map_or_else(String::new, |meta| meta.explanation.clone());
        record.push(row.row_number.to_string());
        record.push(reason);
        record.push(row.reason_detail.clone().unwrap_or(explanation));
        record.push(row.suggested_fix.clone().unwrap_or_default());
        record.push(
            row.existing_lead_id
                .map(|id| id.as_uuid().to_string())
                .unwrap_or_default(),
        );
        record.push(batch.as_uuid().to_string());
        writer.write_record(&record)?;
    }
    writer.flush()?;
    let bytes = writer
        .into_inner()
        .map_err(|error| csv::Error::from(error.into_error()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn json_to_cell(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Parse a CSV body into staged rows.
///
/// An unparseable line becomes a `PARSE_ERROR` ledger entry rather than a
/// failure: "never dropped, never fatal" (design-ux-flows §2.6.3). The header
/// is returned so the rejects file can reproduce the original column order.
#[must_use]
pub fn stage_csv(
    body: &str,
    delimiter: u8,
    mapping: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<StagedRow>, i64) {
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .from_reader(body.as_bytes());
    let header: Vec<String> = reader.headers().map_or_else(
        |_| Vec::new(),
        |record| record.iter().map(str::to_owned).collect(),
    );

    let mut staged = Vec::new();
    let mut row_number = 0_i64;
    let mut unparseable = 0_i64;
    for record in reader.records() {
        row_number += 1;
        match record {
            // A record whose shape does not match the header cannot be mapped
            // reliably. The classic case is an unterminated quote, which makes
            // the csv reader swallow the rest of the file into a single field;
            // padding the missing columns would invent values and stage a
            // garbage lead silently, which is the "whole file landed in one
            // column" failure this importer exists to make visible. The reader
            // stays `flexible` so the row still reaches us and can be reported
            // with real numbers instead of aborting the batch.
            Ok(record) if !header.is_empty() && record.len() != header.len() => {
                unparseable += 1;
                let detail = format!(
                    "expected {} field(s) to match the header, found {}",
                    header.len(),
                    record.len()
                );
                staged.push(StagedRow {
                    id: Uuid::now_v7(),
                    row_number,
                    raw: serde_json::json!({ "_parse_error": detail.clone() }),
                    mapped: None,
                    outcome: "dropped".to_owned(),
                    reason_code: Some("PARSE_ERROR".to_owned()),
                    reason_detail: Some(detail),
                    suggested_fix: Some(
                        "Check the delimiter and quote character detected for this file".to_owned(),
                    ),
                });
            }
            Ok(record) => {
                let raw: BTreeMap<String, String> = header
                    .iter()
                    .enumerate()
                    .map(|(index, column)| {
                        (
                            column.clone(),
                            record.get(index).unwrap_or_default().to_owned(),
                        )
                    })
                    .collect();
                let mapped = map_row(row_number, &raw, mapping);
                staged.push(StagedRow {
                    id: Uuid::now_v7(),
                    row_number,
                    raw: to_json_object(&raw),
                    mapped: Some(mapped_json(&mapped)),
                    outcome: "pending".to_owned(),
                    reason_code: None,
                    reason_detail: None,
                    suggested_fix: None,
                });
            }
            Err(error) => {
                unparseable += 1;
                staged.push(StagedRow {
                    id: Uuid::now_v7(),
                    row_number,
                    raw: serde_json::json!({ "_parse_error": error.to_string() }),
                    mapped: None,
                    outcome: "dropped".to_owned(),
                    reason_code: Some("PARSE_ERROR".to_owned()),
                    reason_detail: Some(error.to_string()),
                    suggested_fix: Some(
                        "Check the delimiter and quote character detected for this file".to_owned(),
                    ),
                });
            }
        }
    }
    (header, staged, unparseable)
}

fn to_json_object(raw: &BTreeMap<String, String>) -> serde_json::Value {
    serde_json::Value::Object(
        raw.iter()
            .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
            .collect(),
    )
}

/// The mapped form stored on the row.
///
/// `email_normalized` is stored explicitly, because it is the key
/// `import_batch::history_for_email` answers "why is this lead not here?" with
/// — for an address that has no lead at all, for as long as the batch is kept.
fn mapped_json(row: &MappedRow) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (key, value) in &row.values {
        object.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    if !row.custom.is_empty() {
        object.insert(
            "custom_fields".to_owned(),
            serde_json::Value::Object(
                row.custom
                    .iter()
                    .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
                    .collect(),
            ),
        );
    }
    if let Some(email) = row.values.get("email")
        && let Ok(normalized) = normalize_email(email)
    {
        object.insert(
            "email_normalized".to_owned(),
            serde_json::Value::String(normalized.normalized),
        );
    }
    serde_json::Value::Object(object)
}

/// Rebuild a mapped row from what was staged.
#[must_use]
pub fn row_from_record(record: &ImportRowRecord) -> Option<MappedRow> {
    let raw = record.raw.as_ref()?.as_object()?;
    let raw_map: BTreeMap<String, String> = raw
        .iter()
        .map(|(key, value)| (key.clone(), json_to_cell(value)))
        .collect();
    let mapped = record.mapped.as_ref()?.as_object()?;
    let mut values = BTreeMap::new();
    let mut custom = BTreeMap::new();
    for (key, value) in mapped {
        if key == "custom_fields" {
            if let Some(object) = value.as_object() {
                for (custom_key, custom_value) in object {
                    custom.insert(custom_key.clone(), json_to_cell(custom_value));
                }
            }
        } else if key != "email_normalized" {
            values.insert(key.clone(), json_to_cell(value));
        }
    }
    Some(MappedRow {
        row_number: record.row_number,
        raw: raw_map,
        values,
        custom,
    })
}

/// The role local-parts the `ROLE_ADDRESS` bucket uses.
///
/// A shipped default the operator can extend. The list is short on purpose:
/// a false positive here silently drops a real prospect, and the bucket is
/// flippable precisely because the judgement is ours and not a fact.
#[must_use]
pub fn default_role_locals() -> BTreeSet<String> {
    [
        "info",
        "sales",
        "support",
        "contact",
        "hello",
        "admin",
        "office",
        "team",
        "help",
        "billing",
        "accounts",
        "enquiries",
        "inquiries",
        "marketing",
        "press",
        "media",
        "jobs",
        "careers",
        "hr",
        "noreply",
        "no-reply",
        "postmaster",
        "abuse",
        "webmaster",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// The handler
// ─────────────────────────────────────────────────────────────────────────────

/// Which pass the job is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportPhase {
    /// Plan every staged row and write the projected balance sheet. Writes
    /// nothing to `lead`.
    Reconcile,
    /// Write the leads an operator confirmed.
    Apply,
}

/// The job payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ImportJobPayload {
    /// Which batch.
    pub import_batch_id: ImportBatchId,
    /// Which pass.
    pub phase: ImportPhase,
}

/// Runs both passes of an import.
#[derive(Debug, Default)]
pub struct LeadImportHandler;

#[async_trait]
impl JobHandler for LeadImportHandler {
    fn kind(&self) -> &'static str {
        JOB_KIND
    }

    /// A 100k-row import legitimately takes longer than the default lease, so
    /// it says so rather than having its work reclaimed underneath it.
    fn max_runtime(&self) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_hours(1))
    }

    /// An import streams a whole file and holds a transaction per chunk, so a
    /// box that happily runs fifty sends should not run fifty imports.
    fn max_concurrency(&self) -> u32 {
        2
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let payload: ImportJobPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("import_payload_invalid", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent(
                "import_workspace_missing",
                "an import belongs to a workspace",
            )
        })?;
        run_phase(ctx, workspace, payload.import_batch_id, payload.phase).await
    }
}

/// Run one pass of an import.
///
/// Public so the service layer can run the reconcile pass inline for a small
/// file and hand the balance sheet back in the same request.
pub async fn run_phase(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    batch_id: ImportBatchId,
    phase: ImportPhase,
) -> Result<(), JobError> {
    let scope = WorkspaceScope::system_for(workspace);
    let now = ctx.now();

    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;

    let batch = import_batch::find(&mut conn, workspace, batch_id)
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?
        .ok_or_else(|| JobError::permanent("import_batch_missing", "no such import batch"))?;

    let state = BatchState::parse(&batch.state)
        .ok_or_else(|| JobError::permanent("import_state_unknown", batch.state.clone()))?;

    // The gate, in code as well as in the schema: `apply` runs only from a
    // state that has a confirmed balance sheet behind it.
    match phase {
        ImportPhase::Reconcile => {
            if !matches!(state, BatchState::Staging | BatchState::Reconciling) {
                return Ok(());
            }
        }
        ImportPhase::Apply => {
            if !matches!(state, BatchState::AwaitingReview | BatchState::Held) {
                return Err(JobError::permanent(
                    "import_not_confirmed",
                    format!(
                        "an import in `{}` has no confirmed reconciliation to apply",
                        batch.state
                    ),
                ));
            }
        }
    }

    let rules = ImportRules::from_stored(&batch.dedupe_mode, &batch.rules);
    let catalogue = load_catalogue(&mut conn).await?;

    let target_state = match phase {
        ImportPhase::Reconcile => BatchState::Reconciling,
        ImportPhase::Apply => BatchState::Applying,
    };
    import_batch::set_state(&mut conn, workspace, batch_id, target_state, now)
        .await
        .map_err(|error| JobError::retryable("import_state", error.to_string()))?;

    let mut after: Option<i64> = None;
    let mut updates = 0_i64;
    loop {
        let records = import_batch::rows_page(
            &mut conn,
            workspace,
            batch_id,
            Some("pending"),
            after,
            CHUNK_ROWS,
        )
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;
        if records.is_empty() {
            break;
        }
        after = records.last().map(|record| record.row_number);

        let rows: Vec<MappedRow> = records.iter().filter_map(row_from_record).collect();
        let context = build_context(&mut conn, workspace, &rows, now)
            .await
            .map_err(|error| JobError::retryable("import_context", error.to_string()))?;
        let plans = plan_rows(
            &rows,
            &context,
            &rules,
            lead_source_kind(&batch.source_kind),
            Some(batch_id),
        );

        match phase {
            ImportPhase::Reconcile => {
                // Only the drops are written back in this pass: a `created` or
                // `updated` verdict before the write would be a claim about
                // something that has not happened. The sheet still forecasts
                // the updates, so the plan counts them.
                for plan in &plans {
                    updates += i64::from(matches!(plan, RowPlan::Update { .. }));
                }
                let verdicts: Vec<RowVerdict> = plans
                    .iter()
                    .filter(|plan| plan.reason_code().is_some())
                    .map(RowPlan::verdict)
                    .collect();
                import_batch::set_outcomes(&mut conn, batch_id, &verdicts, now)
                    .await
                    .map_err(|error| JobError::retryable("import_db", error.to_string()))?;
            }
            ImportPhase::Apply => {
                apply_chunk(ctx, workspace, &batch, &plans, now)
                    .await
                    .map_err(|error| JobError::retryable("import_apply", error.to_string()))?;
            }
        }
    }

    finish_phase(
        &mut conn, workspace, batch_id, phase, updates, &catalogue, now,
    )
    .await
}

/// Translate `import_batch.source_kind` into the value `lead.source_kind`
/// permits.
///
/// **Two different closed vocabularies, in two different migrations, with three
/// values that overlap in spelling and three that do not.** `import_batch`
/// (0094) says how the rows arrived — `file`, `url`, `sql`; `lead` (0083) says
/// what a lead's provenance is — `csv_import`, `url_source`, `sql_source`.
/// `plan_rows` used to be handed the batch's word and pass it straight through
/// to `LeadInput::new`, so the *most common import there is* — a CSV upload,
/// which `crates/tp-api/src/v1/leads.rs:1072` stamps `file` — reached
/// `repo::lead::insert` with a `source_kind` its CHECK constraint rejects. The
/// apply pass failed with `lead_source_kind_chk` on the first row it tried to
/// write, `run_phase` turned that into a retryable job error, and the batch sat
/// in `applying` having created nothing.
///
/// Six values collide harmlessly (`google_sheets`, `hubspot`, `pipedrive`,
/// `api`, `webhook`, `discovery`), which is exactly why this went unnoticed:
/// every path that shares a spelling worked, and the three that do not are the
/// file, the URL and the SQL source.
///
/// Unknown values fall back to `api` rather than passing through, because
/// passing through is the bug: a value this function has never heard of is a
/// value the `lead` constraint has never heard of either.
#[must_use]
pub fn lead_source_kind(batch_source_kind: &str) -> &'static str {
    match batch_source_kind {
        "file" => "csv_import",
        "url" => "url_source",
        "sql" => "sql_source",
        "google_sheets" => "google_sheets",
        "hubspot" => "hubspot",
        "pipedrive" => "pipedrive",
        "webhook" => "webhook",
        "discovery" => "discovery",
        _ => "api",
    }
}

/// Fetch everything the planner needs about the world, for one chunk.
async fn build_context(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    rows: &[MappedRow],
    now: DateTime<Utc>,
) -> Result<PlanContext, tp_db::DbError> {
    let mut hashes: Vec<Vec<u8>> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    let mut candidates: Vec<suppression::Candidate> = Vec::new();

    for row in rows {
        let email = row
            .values
            .get("email")
            .and_then(|raw| normalize_email(raw).ok());
        let company_domain = row
            .values
            .get("company_domain")
            .and_then(|value| registrable_domain(value))
            .or_else(|| {
                row.values
                    .get("website")
                    .and_then(|url| host_of_website(url))
            })
            .or_else(|| {
                email
                    .as_ref()
                    .and_then(|email| registrable_domain(&email.domain))
            });
        if let Some(email) = &email {
            hashes.push(email.sha256.clone());
        }
        if let Some(key) = identity_key(
            None,
            row.values.get("full_name").map(String::as_str),
            company_domain.as_deref(),
        ) {
            keys.push(key);
        }
        candidates.push(suppression::Candidate {
            key: row.row_number.to_string(),
            email_sha256: email.as_ref().map(|email| email.sha256.clone()),
            email_domain: email.as_ref().map(|email| email.domain.clone()),
            company_domain,
        });
    }

    let present = lead::identities_present(conn, workspace, &hashes, &keys).await?;
    let mut existing = HashMap::with_capacity(present.len());
    for row in present {
        let entry = ExistingLead {
            id: row.id,
            last_contacted_at: row.last_contacted_at,
            in_active_campaign: row.active_campaign_count > 0,
            suppressed: row.suppressed_at.is_some(),
        };
        if let Some(hash) = row.email_sha256 {
            existing.insert(LeadIdentity::Email(hash), entry.clone());
        }
        if let Some(key) = row.identity_key {
            existing.insert(LeadIdentity::Key(key), entry);
        }
    }

    let hits = suppression::check(conn, workspace, &candidates, None).await?;
    let suppressed = hits.into_iter().map(|hit| (hit.key.clone(), hit)).collect();

    // outhey:cross-tenant-ok disposable_domain is an instance-level fact
    // about the public internet, registered in rls_exempt_table.
    let disposable: Vec<(String,)> = sqlx::query_as("select domain from disposable_domain")
        .fetch_all(&mut *conn)
        .await?;

    Ok(PlanContext {
        existing,
        suppressed,
        disposable_domains: disposable.into_iter().map(|(domain,)| domain).collect(),
        role_locals: default_role_locals(),
        now,
    })
}

/// Write one chunk of confirmed plans, in one transaction.
///
/// Lead writes, ledger verdicts and list membership commit together, so a crash
/// mid-import leaves the ledger agreeing with the leads rather than claiming
/// rows that are not there.
///
/// # The plan's contact ceiling
///
/// **This is the write. Nothing downstream of it checks anything**, so the
/// ceiling has to be here. `LeadService::confirm_import` checks the batch's
/// *projected* `will_create` before enqueuing the apply, and that projection is
/// computed by the reconcile pass minutes or hours earlier — it is a good gate
/// against confirming an import that obviously does not fit, and it is not a
/// guarantee. Two batches confirmed in the same minute each see the pre-import
/// count and each fit; between them they do not.
///
/// The entitlement row and the live count are read **once per chunk, on the
/// chunk's own transaction**, and the running total is then kept in memory: a
/// per-row `resolve` would put two indexed reads inside a five-hundred-row loop
/// for a number that cannot change under us within the transaction.
///
/// What is left is bounded and stated rather than papered over: two imports
/// running concurrently in separate transactions cannot see each other's
/// uncommitted inserts under READ COMMITTED, so the pair can overshoot by up to
/// one chunk's worth of rows. A level is corrected by the next daily sample;
/// nothing already stored is ever deleted for exceeding a limit.
///
/// A refused row is **dropped with a named reason**, not lost and not fatal:
/// [`PLAN_LIMIT_CODE`] puts it in the rejects file with every original column,
/// so upgrading and re-importing recovers exactly those rows. Failing the chunk
/// instead would leave the batch stuck in `applying` with some rows written.
#[allow(
    clippy::too_many_lines,
    reason = "one chunk is one transaction, and the transaction is the safety argument: the ceiling is resolved, the running total is kept, and every verdict is written on the same connection as the inserts. Splitting the loop out would hand a caller a `&mut PgTransaction` and the freedom to run the halves apart — which is the check-then-act race this function exists to close"
)]
async fn apply_chunk(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    batch: &import_batch::ImportBatchRow,
    plans: &[RowPlan],
    now: DateTime<Utc>,
) -> Result<(), tp_db::DbError> {
    let scope = WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let mut verdicts: Vec<RowVerdict> = Vec::with_capacity(plans.len());
    let mut members: Vec<LeadId> = Vec::new();

    // With billing off this is one boolean and no query — the self-host
    // contract — and with no `Create` in the chunk there is nothing to guard.
    let creating = plans
        .iter()
        .any(|plan| matches!(plan, RowPlan::Create { .. }));
    let (ceiling, mut stored) = if BillingService::new(ctx.clone()).enabled() && creating {
        let resolved = match enforce::resolve(&mut tx, true, workspace, now).await {
            Ok(resolved) => resolved,
            Err(BillingError::Db(error)) => return Err(error),
            // `resolve` reads one row and can fail only with `Db`; the enum is
            // `#[non_exhaustive]`, so this arm exists for a variant that does
            // not exist yet. Propagating aborts the chunk and writes nothing,
            // which is the fail-closed answer: a ceiling that could not be read
            // is not a ceiling that is not there.
            //
            // `other` is logged rather than interpolated. It used to be
            // `Config(format!("… {other}"))`, which was safe only because the
            // one `BillingError` variant that can carry database text —
            // `BillingError::Db` — is destructured on the line above, so this
            // arm sees a non-`Db` variant. That is a two-line argument standing
            // between PostgreSQL's words and `job.last_error`, which
            // `v1/jobs.rs` serialises verbatim to every workspace role holding
            // `Permission::JobRead`. Reordering the two arms, or a future
            // `BillingError` variant that wraps a `DbError` under a different
            // name, would have broken it silently. `DbError::Config` is now a
            // `&'static str` and this no longer compiles as a `format!`, which
            // is the point.
            Err(other) => {
                tracing::error!(
                    error = %other,
                    workspace = %workspace,
                    batch = %batch.id,
                    "the plan's contact ceiling could not be resolved; the chunk was abandoned"
                );
                return Err(tp_db::DbError::Config(
                    "the plan's contact ceiling could not be resolved, so no row in this \
                     chunk was written. The cause is in the log line for this job.",
                ));
            }
        };
        let stored = u64::try_from(lead::count_live(&mut tx, workspace).await?.max(0)).unwrap_or(0);
        (Some(resolved), stored)
    } else {
        (None, 0)
    };

    for plan in plans {
        match plan {
            RowPlan::Create { row_number, input } => {
                if let Some(resolved) = ceiling.as_ref()
                    && let Allowance::Exceeded { current, limit } =
                        resolved.check_contacts(stored, 1)
                {
                    verdicts.push(RowVerdict {
                        row_number: *row_number,
                        outcome: "dropped".to_owned(),
                        reason_code: Some(PLAN_LIMIT_CODE.to_owned()),
                        reason_detail: Some(format!(
                            "the workspace holds {current} of the {limit} contacts its plan \
                             allows, so this row was not created"
                        )),
                        suggested_fix: None,
                        lead_id: None,
                        existing_lead_id: None,
                    });
                    continue;
                }
                let id = LeadId::new();
                match lead::insert(&mut tx, workspace, id, input, now).await {
                    Ok(_) => {
                        stored = stored.saturating_add(1);
                        members.push(id);
                        verdicts.push(RowVerdict {
                            row_number: *row_number,
                            outcome: "created".to_owned(),
                            reason_code: None,
                            reason_detail: None,
                            suggested_fix: None,
                            lead_id: Some(id),
                            existing_lead_id: None,
                        });
                    }
                    // A unique-index conflict here means the identity appeared
                    // between the plan and the write. That is a **named** drop,
                    // not a lost row.
                    Err(tp_db::DbError::Conflict { constraint }) => {
                        verdicts.push(RowVerdict {
                            row_number: *row_number,
                            outcome: "dropped".to_owned(),
                            reason_code: Some("DUPLICATE_EXISTING".to_owned()),
                            reason_detail: Some(format!(
                                "the identity was created by another writer while this import \
                                 was running ({constraint})"
                            )),
                            suggested_fix: None,
                            lead_id: None,
                            existing_lead_id: None,
                        });
                    }
                    Err(error) => return Err(error),
                }
            }
            RowPlan::Update {
                row_number,
                lead_id,
                input,
                mode,
            } => {
                let updated =
                    lead::apply_update(&mut tx, workspace, *lead_id, input, *mode, now).await?;
                let survived = updated.is_some();
                if survived {
                    members.push(*lead_id);
                }
                verdicts.push(RowVerdict {
                    row_number: *row_number,
                    outcome: if survived { "updated" } else { "dropped" }.to_owned(),
                    reason_code: if survived {
                        None
                    } else {
                        Some("RECYCLED".to_owned())
                    },
                    reason_detail: if survived {
                        None
                    } else {
                        Some("the lead was deleted while this import was running".to_owned())
                    },
                    suggested_fix: None,
                    lead_id: Some(*lead_id),
                    existing_lead_id: Some(*lead_id),
                });
            }
            RowPlan::Drop { .. } => verdicts.push(plan.verdict()),
        }
    }

    if let Some(list_id) = batch.target_lead_list_id {
        lead_list::add_members(
            &mut tx,
            workspace,
            list_id,
            &members,
            lead_list::AddedVia::Import,
            batch.created_by_user_id,
            Some(batch.id),
            None,
            now,
        )
        .await?;
    }

    import_batch::set_outcomes(&mut tx, batch.id, &verdicts, now).await?;
    tx.commit().await?;
    Ok(())
}

/// Recompute the sheet from the ledger, store it, and move the batch on.
///
/// Recomputed from `import_row` rather than accumulated in memory: the ledger
/// is what the operator can click into, so the totals have to be the ledger's
/// totals and not a parallel tally that could disagree with it. The split of the
/// pending rows is the one exception, because the ledger has no row for a plan.
async fn finish_phase(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    batch_id: ImportBatchId,
    phase: ImportPhase,
    planned_updates: i64,
    catalogue: &BTreeMap<String, DropReasonMeta>,
    now: DateTime<Utc>,
) -> Result<(), JobError> {
    let outcomes = import_batch::tally_by_outcome(conn, workspace, batch_id)
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;
    let reasons = import_batch::tally_by_reason(conn, workspace, batch_id)
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;

    let count_of = |name: &str| -> i64 {
        outcomes
            .iter()
            .find(|(outcome, _)| outcome == name)
            .map_or(0, |(_, count)| *count)
    };
    let created = count_of("created");
    let updated = count_of("updated");
    let pending = count_of("pending");
    let dropped_total: i64 = reasons.iter().map(|(_, count)| *count).sum();
    let unparseable = reasons
        .iter()
        .find(|(code, _)| code == "PARSE_ERROR")
        .map_or(0, |(_, count)| *count);

    let dropped: Vec<DropBucket> = reasons
        .iter()
        .filter_map(|(code, count)| {
            catalogue_code(code).map(|reason_code| DropBucket {
                reason_code,
                count: *count,
            })
        })
        .collect();

    // In the reconcile pass the rows that will be written are still `pending`;
    // they are the candidates, and the sheet says so.
    let (will_create, will_update) = match phase {
        ImportPhase::Reconcile => (pending - planned_updates, planned_updates),
        ImportPhase::Apply => (created, updated),
    };
    let parsed = will_create + will_update + dropped_total - unparseable;
    let sheet = Reconciliation {
        rows_in_file: parsed + unparseable,
        rows_parsed: parsed,
        rows_unparseable: unparseable,
        will_create,
        will_update,
        dropped: dropped
            .into_iter()
            .filter(|bucket| bucket.reason_code != "PARSE_ERROR")
            .collect(),
        is_estimate: false,
        scanned_rows: parsed + unparseable,
    };

    if !sheet.balances() {
        return Err(JobError::permanent(
            "import_reconciliation_unbalanced",
            "the reconciliation did not balance; the batch was not advanced",
        ));
    }

    let phase_marker = match phase {
        ImportPhase::Reconcile => Phase::Projected,
        ImportPhase::Apply => Phase::Resolved,
    };
    import_batch::upsert_reconciliation(
        conn,
        workspace,
        batch_id,
        phase_marker,
        &sheet.lines(catalogue),
        now,
    )
    .await
    .map_err(|error| JobError::retryable("import_db", error.to_string()))?;

    import_batch::set_counts(
        conn,
        workspace,
        batch_id,
        sheet.batch_counts(),
        sheet.is_estimate,
        now,
    )
    .await
    .map_err(|error| JobError::retryable("import_db", error.to_string()))?;

    let next = match phase {
        ImportPhase::Reconcile => BatchState::AwaitingReview,
        ImportPhase::Apply => BatchState::Applied,
    };
    import_batch::set_state(conn, workspace, batch_id, next, now)
        .await
        .map_err(|error| JobError::retryable("import_state", error.to_string()))?;

    if phase == ImportPhase::Apply {
        import_batch::set_revertible_until(
            conn,
            workspace,
            batch_id,
            now + Duration::days(DEFAULT_REVERT_WINDOW_DAYS),
            now,
        )
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;
    }
    Ok(())
}

/// Every `drop_reason` code this planner can emit, as a `'static` string.
///
/// The ledger stores codes as text; a reconciliation line borrows a `'static`
/// code so the bucket type stays copyable. A code that is not one of ours came
/// from a newer version and is skipped rather than mis-attributed.
#[must_use]
pub fn catalogue_code(code: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "PARSE_ERROR",
        "MISSING_REQUIRED",
        "FIELD_TYPE_MISMATCH",
        "CUSTOM_FIELD_LIMIT",
        "EMAIL_SYNTAX",
        "EMAIL_MX_MISSING",
        "DUPLICATE_IN_FILE",
        "DUPLICATE_EXISTING",
        "SUPPRESSED_BLOCKLIST",
        "SUPPRESSED_UNSUB",
        "SUPPRESSED_BOUNCE",
        "SUPPRESSED_COMPLAINT",
        "SUPPRESSED_RECENT_CONTACT",
        "ROLE_ADDRESS",
        "DISPOSABLE_DOMAIN",
        PLAN_LIMIT_CODE,
        "VERIFY_INVALID",
        "VERIFY_RISKY_HELD",
        "VERIFY_UNKNOWN_HELD",
        "PROVIDER_ERROR",
        "BUDGET_STOP",
        "RATE_LIMIT_DEFERRED",
        "CANCELLED",
        "MERGED",
        "RECYCLED",
        "ERASED",
    ];
    CODES.iter().copied().find(|known| *known == code)
}

/// Load the seeded reason catalogue.
pub async fn load_catalogue(
    conn: &mut sqlx::PgConnection,
) -> Result<BTreeMap<String, DropReasonMeta>, JobError> {
    let rows = import_batch::drop_reasons(conn)
        .await
        .map_err(|error| JobError::retryable("import_db", error.to_string()))?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.code,
                DropReasonMeta {
                    label: row.label,
                    explanation: row.explanation,
                    is_policy_choice: row.is_policy_choice,
                    is_recoverable: row.is_recoverable,
                },
            )
        })
        .collect())
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn mapped(row_number: i64, email: &str) -> MappedRow {
        let mut raw = BTreeMap::new();
        raw.insert("Email".to_owned(), email.to_owned());
        let mut values = BTreeMap::new();
        values.insert("email".to_owned(), email.to_owned());
        MappedRow {
            row_number,
            raw,
            values,
            custom: BTreeMap::new(),
        }
    }

    fn at(day: u32) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(&format!("2026-06-{day:02}T00:00:00Z"))
            .expect("a fixed instant")
            .with_timezone(&Utc)
    }

    fn context() -> PlanContext {
        PlanContext {
            role_locals: default_role_locals(),
            now: at(10),
            ..PlanContext::default()
        }
    }

    #[test]
    fn twenty_five_rows_that_become_twenty_leads_name_the_other_five() {
        // The headline case, as a test. Five rows are lost; every one of them
        // is named, the sheet balances, and each drop points at its row.
        let mut rows: Vec<MappedRow> = (1..=20)
            .map(|index| mapped(index, &format!("person{index}@target.com")))
            .collect();
        rows.push(mapped(21, "person1@target.com"));
        rows.push(mapped(22, "not-an-address"));
        rows.push(mapped(23, "info@target.com"));
        rows.push(mapped(24, "jo@throwaway.example"));
        rows.push(mapped(25, "blocked@target.com"));

        let mut context = context();
        context
            .disposable_domains
            .insert("throwaway.example".to_owned());
        context.suppressed.insert(
            "25".to_owned(),
            suppression::Hit {
                key: "25".to_owned(),
                entry_id: None,
                entry_type: "email".to_owned(),
                reason: "unsubscribe".to_owned(),
                drop_reason_code: "SUPPRESSED_UNSUB",
                value: Some("blocked@target.com".to_owned()),
                instance_level: false,
            },
        );

        let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
        let sheet = Reconciliation::from_plans(&plans, 25, 0);

        assert_eq!(sheet.will_import(), 20);
        assert_eq!(sheet.total_dropped(), 5);
        assert!(sheet.balances(), "{sheet:?}");

        let named: BTreeMap<&str, i64> = sheet
            .dropped
            .iter()
            .map(|bucket| (bucket.reason_code, bucket.count))
            .collect();
        assert_eq!(named.get("DUPLICATE_IN_FILE"), Some(&1));
        assert_eq!(named.get("EMAIL_SYNTAX"), Some(&1));
        assert_eq!(named.get("ROLE_ADDRESS"), Some(&1));
        assert_eq!(named.get("DISPOSABLE_DOMAIN"), Some(&1));
        assert_eq!(named.get("SUPPRESSED_UNSUB"), Some(&1));

        let dropped_rows: Vec<i64> = plans
            .iter()
            .filter(|plan| plan.reason_code().is_some())
            .map(RowPlan::row_number)
            .collect();
        assert_eq!(dropped_rows, vec![21, 22, 23, 24, 25]);
    }

    #[test]
    fn a_sheet_that_does_not_balance_is_detectable_before_anything_is_written() {
        let rows = vec![mapped(1, "jo@target.com")];
        let plans = plan_rows(
            &rows,
            &context(),
            &ImportRules::default(),
            "csv_import",
            None,
        );
        let good = Reconciliation::from_plans(&plans, 1, 0);
        assert!(good.balances());

        let bad = Reconciliation {
            rows_in_file: 10,
            ..good
        };
        assert!(!bad.balances());
    }

    #[test]
    fn suppression_outranks_every_bucket_the_operator_could_flip() {
        let rows = vec![mapped(1, "info@target.com")];
        let mut context = context();
        context.suppressed.insert(
            "1".to_owned(),
            suppression::Hit {
                key: "1".to_owned(),
                entry_id: None,
                entry_type: "email".to_owned(),
                reason: "complaint".to_owned(),
                drop_reason_code: "SUPPRESSED_COMPLAINT",
                value: None,
                instance_level: true,
            },
        );
        let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
        assert_eq!(plans[0].reason_code(), Some("SUPPRESSED_COMPLAINT"));
    }

    #[test]
    fn suppression_cannot_be_switched_off() {
        let stored = ImportRules::from_stored(
            "skip",
            &serde_json::json!({ "skip_suppressed": false, "exclude_role_addresses": false }),
        );
        assert!(stored.skip_suppressed());
        assert!(!stored.exclude_role_addresses);
        assert_eq!(stored.duplicate_policy, DuplicatePolicy::Skip);
    }

    #[test]
    fn a_duplicate_becomes_an_update_and_is_never_silently_lost() {
        let rows = vec![mapped(1, "jo@target.com")];
        let mut context = context();
        let existing = LeadId::new();
        let email = normalize_email("jo@target.com").expect("valid");
        context.existing.insert(
            LeadIdentity::Email(email.sha256.clone()),
            ExistingLead {
                id: existing,
                last_contacted_at: None,
                in_active_campaign: false,
                suppressed: false,
            },
        );

        let fill = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
        assert!(matches!(
            fill[0],
            RowPlan::Update {
                mode: WriteMode::FillEmpty,
                ..
            }
        ));

        let skip_rules = ImportRules {
            duplicate_policy: DuplicatePolicy::Skip,
            ..ImportRules::default()
        };
        let skipped = plan_rows(&rows, &context, &skip_rules, "csv_import", None);
        assert_eq!(skipped[0].reason_code(), Some("DUPLICATE_EXISTING"));
        match &skipped[0] {
            RowPlan::Drop {
                existing_lead_id, ..
            } => assert_eq!(*existing_lead_id, Some(existing)),
            other => panic!("expected a drop, got {other:?}"),
        }
    }

    #[test]
    fn recency_never_drops_a_row_that_is_only_filling_fields() {
        // design-ux-flows §2.6.3's scoping fix: re-importing an updated export
        // of a list you are actively working must not drop exactly the rows it
        // was meant to update.
        let rows = vec![mapped(1, "jo@target.com")];
        let mut context = context();
        let email = normalize_email("jo@target.com").expect("valid");
        context.existing.insert(
            LeadIdentity::Email(email.sha256),
            ExistingLead {
                id: LeadId::new(),
                last_contacted_at: Some(at(10) - Duration::days(3)),
                in_active_campaign: true,
                suppressed: false,
            },
        );
        let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
        assert!(matches!(plans[0], RowPlan::Update { .. }));

        // Under `allow_duplicate` the same row *would* create a new lead, and
        // there the recency rule does apply.
        let rules = ImportRules {
            duplicate_policy: DuplicatePolicy::AllowDuplicate,
            ..ImportRules::default()
        };
        let plans = plan_rows(&rows, &context, &rules, "csv_import", None);
        assert_eq!(plans[0].reason_code(), Some("SUPPRESSED_RECENT_CONTACT"));
    }

    #[test]
    fn every_drop_reason_this_planner_emits_is_in_the_seeded_catalogue() {
        // A code this planner invented would violate the FK on
        // `import_row.reason_code`; catching it here is cheaper.
        for code in [
            "EMAIL_SYNTAX",
            "MISSING_REQUIRED",
            "DUPLICATE_IN_FILE",
            "DUPLICATE_EXISTING",
            "ROLE_ADDRESS",
            "DISPOSABLE_DOMAIN",
            "SUPPRESSED_RECENT_CONTACT",
            "SUPPRESSED_UNSUB",
            "SUPPRESSED_COMPLAINT",
            "SUPPRESSED_BOUNCE",
            "SUPPRESSED_BLOCKLIST",
            "PARSE_ERROR",
            "RECYCLED",
        ] {
            assert_eq!(catalogue_code(code), Some(code), "{code}");
        }
        assert_eq!(catalogue_code("INVENTED_REASON"), None);
    }

    #[test]
    fn header_mapping_suggests_and_never_silently_discards_a_column() {
        let headers = vec![
            "Email Address".to_owned(),
            "First".to_owned(),
            "Company".to_owned(),
            "ICP Score".to_owned(),
        ];
        let mapping = suggest_mapping(&headers);
        assert_eq!(
            mapping.get("Email Address").map(String::as_str),
            Some("email")
        );
        assert_eq!(mapping.get("First").map(String::as_str), Some("first_name"));
        assert_eq!(
            mapping.get("Company").map(String::as_str),
            Some("company_name")
        );
        assert_eq!(
            mapping.get("ICP Score").map(String::as_str),
            Some("custom_fields.icp_score")
        );
    }

    #[test]
    fn a_second_column_claiming_the_same_field_becomes_a_custom_field() {
        let headers = vec!["Email".to_owned(), "Work Email".to_owned()];
        let mapping = suggest_mapping(&headers);
        assert_eq!(mapping.get("Email").map(String::as_str), Some("email"));
        assert_eq!(
            mapping.get("Work Email").map(String::as_str),
            Some("custom_fields.work_email")
        );
    }

    #[test]
    fn custom_field_keys_match_the_schemas_shape() {
        assert_eq!(slug("ICP Score"), "icp_score");
        assert_eq!(slug("  weird//name  "), "weird_name");
        assert_eq!(slug("2026 revenue"), "f_2026_revenue");
        assert!(slug(&"x".repeat(200)).len() <= 64);
    }

    #[test]
    fn the_delimiter_is_detected_and_stated_rather_than_assumed() {
        assert_eq!(detect_delimiter("a,b,c\n1,2,3\n"), b',');
        assert_eq!(detect_delimiter("a;b;c\n1;2;3\n"), b';');
        assert_eq!(detect_delimiter("a\tb\tc\n1\t2\t3\n"), b'\t');
        assert_eq!(detect_delimiter("a|b|c\n1|2|3\n"), b'|');
    }

    #[test]
    fn staging_maps_every_row_and_records_the_dedupe_key_for_later_questions() {
        let body = "Email,ICP Score\nJo@Target.com,82\n";
        let mapping = suggest_mapping(&["Email".to_owned(), "ICP Score".to_owned()]);
        let (header, staged, unparseable) = stage_csv(body, b',', &mapping);
        assert_eq!(header, vec!["Email".to_owned(), "ICP Score".to_owned()]);
        assert_eq!(unparseable, 0);
        assert_eq!(staged.len(), 1);
        let mapped = staged[0].mapped.as_ref().expect("mapped");
        assert_eq!(
            mapped.get("email_normalized").and_then(|v| v.as_str()),
            Some("jo@target.com")
        );
        // The raw row is kept byte-for-byte, case and all.
        assert_eq!(
            staged[0].raw.get("Email").and_then(|v| v.as_str()),
            Some("Jo@Target.com")
        );
    }

    #[test]
    fn the_rejects_file_keeps_every_original_column_and_adds_the_underscore_ones() {
        let record = ImportRowRecord {
            id: Uuid::now_v7(),
            import_batch_id: ImportBatchId::new(),
            row_number: 7,
            raw: Some(serde_json::json!({ "Email": "info@target.com", "Notes": "a, b" })),
            mapped: None,
            outcome: "dropped".to_owned(),
            reason_code: Some("ROLE_ADDRESS".to_owned()),
            reason_detail: Some("`info@` is a shared mailbox".to_owned()),
            suggested_fix: None,
            lead_id: None,
            existing_lead_id: None,
            repaired_at: None,
            restored_at: None,
            resolved_at: None,
            created_at: at(1),
        };
        let header = vec!["Email".to_owned(), "Notes".to_owned()];
        let batch = ImportBatchId::new();
        let csv = rejects_csv(&header, &[record], &BTreeMap::new(), batch).expect("renders");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next(),
            Some(
                "Email,Notes,_row_number,_reason_code,_reason,_suggested_fix,_existing_lead_id,\
                 _batch_id"
            )
        );
        let row = lines.next().expect("one row");
        assert!(
            row.starts_with("info@target.com,\"a, b\",7,ROLE_ADDRESS,"),
            "{row}"
        );
        assert!(row.ends_with(&batch.as_uuid().to_string()), "{row}");
    }

    #[test]
    fn the_post_write_delta_names_what_changed_after_the_operator_confirmed() {
        let projected = Reconciliation {
            rows_in_file: 100,
            rows_parsed: 100,
            will_create: 90,
            dropped: vec![DropBucket {
                reason_code: "DUPLICATE_EXISTING",
                count: 10,
            }],
            ..Reconciliation::default()
        };
        let resolved = Reconciliation {
            rows_in_file: 100,
            rows_parsed: 100,
            will_create: 85,
            dropped: vec![
                DropBucket {
                    reason_code: "DUPLICATE_EXISTING",
                    count: 12,
                },
                DropBucket {
                    reason_code: "VERIFY_INVALID",
                    count: 3,
                },
            ],
            ..Reconciliation::default()
        };
        assert_eq!(
            projected.delta_against(&resolved),
            vec![
                DropBucket {
                    reason_code: "DUPLICATE_EXISTING",
                    count: 2
                },
                DropBucket {
                    reason_code: "VERIFY_INVALID",
                    count: 3
                },
            ]
        );
    }

    #[test]
    fn a_row_with_no_address_and_no_identity_is_refused_by_name() {
        let row = MappedRow {
            row_number: 1,
            raw: BTreeMap::new(),
            values: BTreeMap::new(),
            custom: BTreeMap::new(),
        };
        let refusal = to_input(&row, "csv_import", None).expect_err("no identity");
        assert_eq!(refusal.reason_code, "MISSING_REQUIRED");
    }

    #[test]
    fn a_broken_address_carries_a_one_click_fix_when_there_is_one() {
        let row = mapped(1, "mailto:jo@target.com");
        let refusal = to_input(&row, "csv_import", None).expect_err("mailto is not an address");
        assert_eq!(refusal.reason_code, "EMAIL_SYNTAX");
        assert_eq!(refusal.suggested_fix.as_deref(), Some("Strip `mailto:`"));
    }

    #[test]
    fn the_company_domain_is_derived_so_company_suppression_actually_bites() {
        let mut row = mapped(1, "jo@mail.target.com");
        row.values.insert(
            "website".to_owned(),
            "https://www.target.com/about".to_owned(),
        );
        let input = to_input(&row, "csv_import", None).expect("valid");
        assert_eq!(input.company_domain.as_deref(), Some("target.com"));
    }

    #[test]
    fn balance_sheet_lines_cover_every_bucket_and_end_with_will_import() {
        let sheet = Reconciliation {
            rows_in_file: 10,
            rows_parsed: 10,
            will_create: 7,
            dropped: vec![DropBucket {
                reason_code: "ROLE_ADDRESS",
                count: 3,
            }],
            ..Reconciliation::default()
        };
        let mut catalogue = BTreeMap::new();
        catalogue.insert(
            "ROLE_ADDRESS".to_owned(),
            DropReasonMeta {
                label: "Role address".to_owned(),
                explanation: "Shared mailboxes generate complaints.".to_owned(),
                is_policy_choice: true,
                is_recoverable: true,
            },
        );
        let lines = sheet.lines(&catalogue);
        let dropped = lines
            .iter()
            .find(|line| line.section == "dropped")
            .expect("a dropped line");
        assert_eq!(dropped.reason_code.as_deref(), Some("ROLE_ADDRESS"));
        assert_eq!(dropped.label, "Role address");
        assert!(dropped.is_policy_choice);
        assert!(!dropped.is_included);
        let last = lines.last().expect("a last line");
        assert_eq!(last.section, "will_import");
        assert_eq!(last.row_count, 7);
    }

    #[test]
    fn chunked_sheets_add_up_to_the_whole_file() {
        let mut whole = Reconciliation {
            rows_in_file: 2,
            rows_parsed: 2,
            will_create: 2,
            ..Reconciliation::default()
        };
        whole.absorb(&Reconciliation {
            rows_in_file: 3,
            rows_parsed: 3,
            will_create: 1,
            dropped: vec![DropBucket {
                reason_code: "EMAIL_SYNTAX",
                count: 2,
            }],
            ..Reconciliation::default()
        });
        assert_eq!(whole.rows_in_file, 5);
        assert_eq!(whole.will_import(), 3);
        assert_eq!(whole.total_dropped(), 2);
        assert!(whole.balances());
    }
}
