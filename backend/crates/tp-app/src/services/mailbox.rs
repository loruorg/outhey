//! Mailboxes: connecting them, probing them, planning capacity for them, and
//! deciding how much each one may send today.
//!
//! # What is pure and what is not
//!
//! [`discovery`], [`bulk`], [`capacity`], [`ramp`] and [`rotation`] are pure
//! functions over plain data. They hold the decisions worth arguing with — how
//! a hostname is inferred, what a CSV row means, how many mailboxes a target
//! volume needs, what today's ceiling is, and why a mailbox is or is not in
//! rotation — and every one of them is testable without a socket or a database.
//! [`MailboxService`] is the part that combines them with persistence.
//!
//! # The rule that shows up everywhere below
//!
//! **No opaque composite score.** [`rotation::Ladder`] is a product of named
//! multipliers, each attached to one signal with its own threshold and its own
//! evidence count. Nothing is summed, nothing is renormalised, and an
//! unmeasured signal contributes `None` — never `1.00`. Treating "we could not
//! measure this" as "this is fine" is how a mailbox reads healthy while its
//! mail is in spam.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_db::repo::event::ActorKind;
use tp_db::repo::mailbox as repo;
use tp_db::tx::{Actor, WorkspaceScope};
use tp_domain::error::{DomainError, FieldError, ValidationErrors};
use tp_domain::ids::{DomainId, MailboxAliasId, MailboxId, UserId, WorkspaceId};

use tp_mail::smtp::TlsSettings;

use crate::AppCtx;
use crate::entitlement::enforce;
use crate::services::billing::BillingService;
use crate::services::webhook::{Emission, emit};

// ── connection discovery ────────────────────────────────────────────────────

/// Inferring IMAP and SMTP endpoints from an address.
///
/// The order is fixed by design-ux-flows §2.4.5, and the *method* is reported
/// per row rather than hidden: an operator who can see "inferred from MX" knows
/// which rows to check by hand.
pub mod discovery {
    /// Where an endpoint came from.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Method {
        /// The operator typed it.
        Operator,
        /// Matched against the bundled MX-keyed provider table.
        MxTable,
        /// RFC 6186 `_imaps._tcp` / `_submission._tcp` SRV records.
        Srv,
        /// Mozilla autoconfig on the operator's own domain.
        Autoconfig,
        /// Microsoft autodiscover.
        Autodiscover,
        /// A TLS handshake against `mail.`, `imap.`, `smtp.`.
        Probe,
    }

    impl Method {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Operator => "operator",
                Self::MxTable => "mx_table",
                Self::Srv => "srv",
                Self::Autoconfig => "autoconfig",
                Self::Autodiscover => "autodiscover",
                Self::Probe => "probe",
            }
        }
    }

    /// One inferred pair of endpoints.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Endpoints {
        /// IMAP host.
        pub imap_host: String,
        /// IMAP port.
        pub imap_port: i32,
        /// `tls` | `starttls`.
        pub imap_security: &'static str,
        /// SMTP host.
        pub smtp_host: String,
        /// SMTP port.
        pub smtp_port: i32,
        /// `tls` | `starttls`.
        pub smtp_security: &'static str,
        /// How this was worked out.
        pub method: Method,
        /// The ESP, when the MX identified one.
        pub esp: Option<&'static str>,
    }

    /// One row of the bundled MX-keyed provider table.
    ///
    /// Shipped in the repository and updated with releases. Never fetched at
    /// runtime, so an air-gapped install behaves identically.
    struct Known {
        /// Substring matched against the MX host or the address domain.
        needle: &'static str,
        /// The ESP name written onto the mailbox.
        esp: &'static str,
        /// IMAP host.
        imap_host: &'static str,
        /// SMTP host.
        smtp_host: &'static str,
        /// SMTP port.
        smtp_port: i32,
        /// SMTP transport security.
        smtp_security: &'static str,
    }

    /// The table itself.
    const TABLE: &[Known] = &[
        Known {
            needle: "google.com",
            esp: "google",
            imap_host: "imap.gmail.com",
            smtp_host: "smtp.gmail.com",
            smtp_port: 587,
            smtp_security: "starttls",
        },
        Known {
            needle: "googlemail.com",
            esp: "google",
            imap_host: "imap.gmail.com",
            smtp_host: "smtp.gmail.com",
            smtp_port: 587,
            smtp_security: "starttls",
        },
        Known {
            needle: "outlook.com",
            esp: "microsoft",
            imap_host: "outlook.office365.com",
            smtp_host: "smtp.office365.com",
            smtp_port: 587,
            smtp_security: "starttls",
        },
        Known {
            needle: "protection.outlook.com",
            esp: "microsoft",
            imap_host: "outlook.office365.com",
            smtp_host: "smtp.office365.com",
            smtp_port: 587,
            smtp_security: "starttls",
        },
        Known {
            needle: "zoho.com",
            esp: "zoho",
            imap_host: "imap.zoho.com",
            smtp_host: "smtp.zoho.com",
            smtp_port: 465,
            smtp_security: "tls",
        },
        Known {
            needle: "zoho.eu",
            esp: "zoho",
            imap_host: "imap.zoho.eu",
            smtp_host: "smtp.zoho.eu",
            smtp_port: 465,
            smtp_security: "tls",
        },
        Known {
            needle: "fastmail.com",
            esp: "fastmail",
            imap_host: "imap.fastmail.com",
            smtp_host: "smtp.fastmail.com",
            smtp_port: 465,
            smtp_security: "tls",
        },
        Known {
            needle: "mail.protonmail.ch",
            esp: "proton",
            imap_host: "127.0.0.1",
            smtp_host: "127.0.0.1",
            smtp_port: 1025,
            smtp_security: "starttls",
        },
    ];

    /// Infer endpoints from the MX host, when we recognise it.
    ///
    /// The MX is the strongest signal available without a network round trip to
    /// the mailbox itself: it says who actually handles the domain's mail, not
    /// who the domain name suggests.
    #[must_use]
    pub fn from_mx(mx_host: &str) -> Option<Endpoints> {
        let needle = mx_host.trim_end_matches('.').to_lowercase();
        let known = TABLE.iter().find(|row| needle.contains(row.needle))?;
        Some(Endpoints {
            imap_host: known.imap_host.to_owned(),
            imap_port: 993,
            imap_security: "tls",
            smtp_host: known.smtp_host.to_owned(),
            smtp_port: known.smtp_port,
            smtp_security: known.smtp_security,
            method: Method::MxTable,
            esp: Some(known.esp),
        })
    }

    /// The hostnames a probe should try, in order, for a domain we do not know.
    ///
    /// Last resort, and reported as such. `mail.` first because it is by far
    /// the most common on the small hosts this path actually sees.
    #[must_use]
    pub fn probe_candidates(domain: &str) -> Vec<(String, String)> {
        ["mail", "imap", "smtp"]
            .iter()
            .map(|prefix| (format!("{prefix}.{domain}"), format!("{prefix}.{domain}")))
            .collect()
    }

    /// A conventional guess for a domain with no recognised MX.
    ///
    /// Explicitly labelled [`Method::Probe`] so the import preview renders it in
    /// a lighter weight than a value the operator supplied. A guess presented as
    /// a fact is how two hundred rows fail at once.
    #[must_use]
    pub fn conventional(domain: &str) -> Endpoints {
        Endpoints {
            imap_host: format!("mail.{domain}"),
            imap_port: 993,
            imap_security: "tls",
            smtp_host: format!("mail.{domain}"),
            smtp_port: 587,
            smtp_security: "starttls",
            method: Method::Probe,
            esp: None,
        }
    }

    /// Is this port pair one where plaintext could ever be acceptable?
    ///
    /// Plaintext transport is only permitted against a private-range host, and
    /// the schema enforces the opt-in. This is the readable half of that rule.
    #[must_use]
    #[allow(
        clippy::match_same_arms,
        reason = "993 and 465 are named explicitly because they are the implicit-TLS ports; that they land on the same answer as the default is a fact about TLS, not duplication to collapse"
    )]
    pub fn security_for_port(port: i32) -> &'static str {
        match port {
            993 | 465 => "tls",
            143 | 587 | 25 | 2525 => "starttls",
            _ => "tls",
        }
    }
}

// ── bulk connect ────────────────────────────────────────────────────────────

/// Parsing the three input forms `/mailboxes/import` accepts.
///
/// **Credentials never touch disk.** A parsed row holds its password in memory
/// only until the service seals it into a `mailbox_credential` row; the staging
/// representation below has no `Debug` that prints it and the preview carries a
/// masked marker rather than the value.
pub mod bulk {
    use std::fmt;

    /// One parsed row, before anything is stored.
    #[derive(Clone, PartialEq, Eq)]
    pub struct Row {
        /// The address.
        pub email: String,
        /// IMAP password, when supplied.
        pub imap_password: Option<String>,
        /// SMTP password. Falls back to the IMAP one when the operator supplied
        /// a single password — which is the shape provisioning output arrives
        /// in.
        pub smtp_password: Option<String>,
        /// IMAP host, when supplied.
        pub imap_host: Option<String>,
        /// IMAP port.
        pub imap_port: Option<i32>,
        /// SMTP host.
        pub smtp_host: Option<String>,
        /// SMTP port.
        pub smtp_port: Option<i32>,
        /// From-name, first half.
        pub first_name: Option<String>,
        /// From-name, second half.
        pub last_name: Option<String>,
        /// Campaign ceiling, capped on bulk entry.
        pub daily_limit: Option<i32>,
        /// Labels.
        pub tags: Vec<String>,
        /// 1-based line in the source, so a failure CSV round-trips.
        pub line: usize,
    }

    impl fmt::Debug for Row {
        /// Never prints a password, not even its length.
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Row")
                .field("email", &self.email)
                .field("line", &self.line)
                .field("has_imap_password", &self.imap_password.is_some())
                .field("has_smtp_password", &self.smtp_password.is_some())
                .finish_non_exhaustive()
        }
    }

    /// A row that could not be parsed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Rejected {
        /// 1-based line in the source.
        pub line: usize,
        /// A stable code, so failures group by cause rather than by row.
        pub code: &'static str,
        /// One line of explanation. **Never contains the row's text**, because
        /// the row's text contains a password.
        pub detail: String,
    }

    /// What a whole parse produced.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Parsed {
        /// Rows that will be attempted.
        pub rows: Vec<Row>,
        /// Rows that will not.
        pub rejected: Vec<Rejected>,
    }

    /// The ceiling applied to `daily_limit` on bulk entry.
    ///
    /// Higher values are accepted only through a per-mailbox `PATCH`, which is
    /// friction placed exactly where it belongs. An unmeasured default, not a
    /// deliverability claim.
    pub const BULK_DAILY_LIMIT_CAP: i32 = 50;

    /// The largest paste or upload accepted, in rows.
    pub const MAX_ROWS: usize = 5_000;

    /// Parse the paste box: `email:password`, `email,password` or
    /// `email password`, one per line.
    ///
    /// That is the shape provisioning output actually arrives in, which is why
    /// all three separators are accepted rather than one being declared correct.
    #[must_use]
    pub fn parse_pasted(input: &str) -> Parsed {
        let mut parsed = Parsed::default();
        for (index, raw) in input.lines().enumerate() {
            let line = index.saturating_add(1);
            let text = raw.trim();
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            if parsed.rows.len() >= MAX_ROWS {
                parsed.rejected.push(Rejected {
                    line,
                    code: "too_many_rows",
                    detail: format!("Only {MAX_ROWS} rows are accepted in one import."),
                });
                break;
            }
            let split = text
                .split_once(':')
                .or_else(|| text.split_once(','))
                .or_else(|| text.split_once(char::is_whitespace));
            let Some((email, password)) = split else {
                parsed.rejected.push(Rejected {
                    line,
                    code: "no_separator",
                    detail: "Expected `email:password`, `email,password` or `email password`."
                        .to_owned(),
                });
                continue;
            };
            let email = email.trim().to_lowercase();
            let password = password.trim();
            if !looks_like_address(&email) {
                parsed.rejected.push(Rejected {
                    line,
                    code: "invalid_email",
                    detail: "That is not an email address.".to_owned(),
                });
                continue;
            }
            if password.is_empty() {
                parsed.rejected.push(Rejected {
                    line,
                    code: "missing_password",
                    detail: "No password on this line.".to_owned(),
                });
                continue;
            }
            parsed.rows.push(Row {
                email,
                imap_password: Some(password.to_owned()),
                smtp_password: Some(password.to_owned()),
                imap_host: None,
                imap_port: None,
                smtp_host: None,
                smtp_port: None,
                first_name: None,
                last_name: None,
                daily_limit: None,
                tags: Vec::new(),
                line,
            });
        }
        parsed
    }

    /// Parse the CSV form, header-driven so column order does not matter.
    ///
    /// The minimum viable row is `email,password`; every other column is
    /// optional and inferred when absent.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "a single-pass CSV reader that must never print or echo a password; the per-column handling is linear and splitting it would widen the surface that touches the secret"
    )]
    pub fn parse_csv(input: &str) -> Parsed {
        let mut parsed = Parsed::default();
        let mut lines = input.lines().enumerate();
        let Some((_, header_line)) = lines.next() else {
            return parsed;
        };
        let header: Vec<String> = header_line
            .split(',')
            .map(|column| column.trim().trim_matches('"').to_lowercase())
            .collect();
        let index_of = |name: &str| header.iter().position(|column| column == name);

        let email_at = index_of("email");
        let password_at = index_of("password");
        let imap_password_at = index_of("imap_password");
        let smtp_password_at = index_of("smtp_password");
        let imap_host_at = index_of("imap_host");
        let imap_port_at = index_of("imap_port");
        let smtp_host_at = index_of("smtp_host");
        let smtp_port_at = index_of("smtp_port");
        let first_name_at = index_of("first_name");
        let last_name_at = index_of("last_name");
        let daily_limit_at = index_of("daily_limit");
        let tags_at = index_of("tags");

        let Some(email_at) = email_at else {
            parsed.rejected.push(Rejected {
                line: 1,
                code: "missing_email_column",
                detail: "The header has no `email` column.".to_owned(),
            });
            return parsed;
        };

        for (index, raw) in lines {
            let line = index.saturating_add(1);
            if raw.trim().is_empty() {
                continue;
            }
            if parsed.rows.len() >= MAX_ROWS {
                parsed.rejected.push(Rejected {
                    line,
                    code: "too_many_rows",
                    detail: format!("Only {MAX_ROWS} rows are accepted in one import."),
                });
                break;
            }
            let cells: Vec<&str> = raw
                .split(',')
                .map(|cell| cell.trim().trim_matches('"'))
                .collect();
            let cell = |at: Option<usize>| -> Option<String> {
                at.and_then(|position| cells.get(position))
                    .map(|value| (*value).to_owned())
                    .filter(|value| !value.is_empty())
            };

            let Some(email) = cell(Some(email_at)).map(|value| value.to_lowercase()) else {
                parsed.rejected.push(Rejected {
                    line,
                    code: "missing_email",
                    detail: "No address in this row.".to_owned(),
                });
                continue;
            };
            if !looks_like_address(&email) {
                parsed.rejected.push(Rejected {
                    line,
                    code: "invalid_email",
                    detail: "That is not an email address.".to_owned(),
                });
                continue;
            }

            let shared = cell(password_at);
            let imap_password = cell(imap_password_at).or_else(|| shared.clone());
            let smtp_password = cell(smtp_password_at).or(shared);
            if imap_password.is_none() {
                parsed.rejected.push(Rejected {
                    line,
                    code: "missing_password",
                    detail: "No IMAP password, and no shared `password` column.".to_owned(),
                });
                continue;
            }

            parsed.rows.push(Row {
                email,
                imap_password,
                smtp_password,
                imap_host: cell(imap_host_at),
                imap_port: cell(imap_port_at).and_then(|value| value.parse().ok()),
                smtp_host: cell(smtp_host_at),
                smtp_port: cell(smtp_port_at).and_then(|value| value.parse().ok()),
                first_name: cell(first_name_at),
                last_name: cell(last_name_at),
                daily_limit: cell(daily_limit_at)
                    .and_then(|value| value.parse::<i32>().ok())
                    .map(|value| value.clamp(0, BULK_DAILY_LIMIT_CAP)),
                tags: cell(tags_at)
                    .map(|value| {
                        value
                            .split(['|', ';'])
                            .map(|tag| tag.trim().to_lowercase())
                            .filter(|tag| !tag.is_empty())
                            .collect()
                    })
                    .unwrap_or_default(),
                line,
            });
        }
        parsed
    }

    /// The downloadable template's header row.
    pub const CSV_TEMPLATE_HEADER: &str = "email,password,imap_host,imap_port,imap_password,\
smtp_host,smtp_port,smtp_password,first_name,last_name,daily_limit,tags";

    /// The failure CSV's header: the original columns plus the two that make the
    /// round trip work.
    ///
    /// The operator fixes the file in a spreadsheet and re-imports only those
    /// rows. That round trip is the actual hundredth-row workflow, and it needs
    /// the stage as well as the message — "connection failed" on 200 rows is
    /// useless.
    pub const CSV_FAILURE_HEADER: &str = "email,stage,error";

    /// A minimal address shape check.
    ///
    /// Deliberately loose: the authority is `tp_domain::validate::email_addr`,
    /// and this exists to reject an obviously wrong line early with a useful
    /// message rather than to re-implement RFC 5322.
    fn looks_like_address(value: &str) -> bool {
        match value.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !value.chars().any(char::is_whitespace)
            }
            None => false,
        }
    }
}

// ── capacity planning ───────────────────────────────────────────────────────

/// Turning a target daily volume into the estate it requires.
///
/// The walkthrough shows the incumbent making the operator do this arithmetic
/// by hand across three screens. Here the operator states the target and the
/// mailbox and domain counts follow, with the same ceiling enforced at send
/// time by [`ramp`] — so the plan and the enforcement cannot drift.
pub mod capacity {
    /// Per-mailbox daily ceiling used when the operator has not set one.
    ///
    /// A convention, not a measurement. Stated as such wherever it is shown.
    pub const DEFAULT_PER_MAILBOX_CEILING: u32 = 30;

    /// Mailboxes per domain used when the operator has not set one.
    ///
    /// We default to 3; the incumbent's guides use 5. **Both are conventions,
    /// not measurements** — fewer mailboxes on a domain means one damaged
    /// mailbox exposes less of that domain's reputation, and that is a
    /// judgement rather than a finding.
    pub const DEFAULT_MAILBOXES_PER_DOMAIN: u32 = 3;

    /// Above this many mailboxes per domain, the planner warns.
    pub const MAILBOXES_PER_DOMAIN_WARN_ABOVE: u32 = 5;

    /// The operator's inputs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Inputs {
        /// Emails per day the operator wants to send.
        pub target_daily_sends: u32,
        /// The per-mailbox ceiling they are willing to run at.
        pub per_mailbox_ceiling: u32,
        /// How many mailboxes they will put on one domain.
        pub mailboxes_per_domain: u32,
        /// How many mailboxes already exist and can send.
        pub existing_mailboxes: u32,
        /// How many sending domains already exist.
        pub existing_domains: u32,
    }

    impl Default for Inputs {
        fn default() -> Self {
            Self {
                target_daily_sends: 0,
                per_mailbox_ceiling: DEFAULT_PER_MAILBOX_CEILING,
                mailboxes_per_domain: DEFAULT_MAILBOXES_PER_DOMAIN,
                existing_mailboxes: 0,
                existing_domains: 0,
            }
        }
    }

    /// A warning raised at the moment an input makes it true.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Warning {
        /// The target cannot be met at the stated ceiling with the stated
        /// estate.
        TargetExceedsEstateCeiling,
        /// More mailboxes per domain than the planner is willing to suggest.
        MailboxesPerDomainHigh,
        /// Every mailbox on one domain: one damaged mailbox exposes all of it.
        SingleDomainConcentration,
        /// A ceiling of zero cannot produce a plan.
        CeilingIsZero,
    }

    impl Warning {
        /// One sentence, rendered verbatim next to the input that caused it.
        #[must_use]
        pub const fn detail(self) -> &'static str {
            match self {
                Self::TargetExceedsEstateCeiling => {
                    "Your target is above what the mailboxes you have can send at this \
                     ceiling. Add mailboxes, or raise the ceiling and accept the risk."
                }
                Self::MailboxesPerDomainHigh => {
                    "More than five mailboxes on one domain means a single damaged mailbox \
                     exposes more of that domain's reputation. We default to three; \
                     Some teams use five. Both are conventions, not measurements."
                }
                Self::SingleDomainConcentration => {
                    "Every mailbox in this plan sits on one domain. If that domain is \
                     damaged, the whole estate stops."
                }
                Self::CeilingIsZero => "A per-mailbox ceiling of zero cannot reach any target.",
            }
        }
    }

    /// What the plan requires.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct Plan {
        /// Emails per day requested.
        pub target_daily_sends: u32,
        /// Mailboxes needed at the stated ceiling.
        pub mailboxes_required: u32,
        /// Domains needed at the stated density.
        pub domains_required: u32,
        /// Mailboxes to add.
        pub mailboxes_to_add: u32,
        /// Domains to add.
        pub domains_to_add: u32,
        /// What the current estate can send per day at the stated ceiling.
        pub current_daily_capacity: u32,
        /// Warnings, raised inline.
        pub warnings: Vec<Warning>,
    }

    /// Compute the estate a target implies.
    ///
    /// `ceil(a / b)` without a bare division, because the workspace denies
    /// integer division outright and the off-by-one it prevents here is the
    /// difference between meeting a target and missing it by one mailbox.
    #[must_use]
    pub fn plan(inputs: &Inputs) -> Plan {
        let mut warnings = Vec::new();

        if inputs.per_mailbox_ceiling == 0 {
            warnings.push(Warning::CeilingIsZero);
            return Plan {
                target_daily_sends: inputs.target_daily_sends,
                mailboxes_required: 0,
                domains_required: 0,
                mailboxes_to_add: 0,
                domains_to_add: 0,
                current_daily_capacity: 0,
                warnings,
            };
        }

        let mailboxes_required = div_ceil(inputs.target_daily_sends, inputs.per_mailbox_ceiling);
        let per_domain = inputs.mailboxes_per_domain.max(1);
        let domains_required = div_ceil(mailboxes_required, per_domain);
        let current_daily_capacity = inputs
            .existing_mailboxes
            .saturating_mul(inputs.per_mailbox_ceiling);

        if inputs.target_daily_sends > current_daily_capacity {
            warnings.push(Warning::TargetExceedsEstateCeiling);
        }
        if inputs.mailboxes_per_domain > MAILBOXES_PER_DOMAIN_WARN_ABOVE {
            warnings.push(Warning::MailboxesPerDomainHigh);
        }
        if domains_required <= 1 && mailboxes_required > 1 {
            warnings.push(Warning::SingleDomainConcentration);
        }

        Plan {
            target_daily_sends: inputs.target_daily_sends,
            mailboxes_required,
            domains_required,
            mailboxes_to_add: mailboxes_required.saturating_sub(inputs.existing_mailboxes),
            domains_to_add: domains_required.saturating_sub(inputs.existing_domains),
            current_daily_capacity,
            warnings,
        }
    }

    /// `ceil(numerator / denominator)` with no bare division and no overflow.
    #[must_use]
    pub fn div_ceil(numerator: u32, denominator: u32) -> u32 {
        if denominator == 0 {
            return 0;
        }
        numerator
            .saturating_add(denominator.saturating_sub(1))
            .checked_div(denominator)
            .unwrap_or(0)
    }
}

// ── ramp and the daily allowance ────────────────────────────────────────────

/// Today's ceiling, as a number of emails and never as a percentage.
pub mod ramp {
    /// The inputs to one day's allowance.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Inputs {
        /// How many ramp days have **accrued**. A day accrues only when the
        /// mailbox completed at least one successful outbound of any class;
        /// idle days do not, because an idle mailbox does not become more
        /// trustworthy by waiting.
        pub ramp_day: u32,
        /// Where the ramp starts.
        pub start: u32,
        /// How much it grows per accrued day.
        pub step: u32,
        /// The ceiling it climbs to.
        pub ceiling: u32,
        /// The rotation multiplier in force, 0.0–1.0.
        pub penalty_multiplier: f64,
        /// The mailbox's own campaign limit.
        pub mailbox_daily_limit: u32,
        /// The domain's ceiling, when one applies.
        pub domain_ceiling: Option<u32>,
        /// Warmup's reservation, taken off the top so campaigns cannot starve
        /// it.
        pub warmup_reserved: u32,
    }

    /// Which cap actually bound the result.
    ///
    /// Named, so the panel can say it. "You may send 11 today" without saying
    /// why is the number-with-no-derivation this product refuses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum LimitingFactor {
        /// The ramp has not reached the ceiling yet.
        Ramp,
        /// The mailbox's own limit.
        MailboxDailyLimit,
        /// The domain's ceiling.
        DomainCeiling,
        /// A health signal reduced it.
        PenaltyMultiplier,
        /// Nothing bound it.
        None,
    }

    impl LimitingFactor {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Ramp => "ramp",
                Self::MailboxDailyLimit => "mailbox_daily_limit",
                Self::DomainCeiling => "domain_ceiling",
                Self::PenaltyMultiplier => "penalty_multiplier",
                Self::None => "none",
            }
        }
    }

    /// One day's computed allowance.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    pub struct Allowance {
        /// The ramp's own number, before any penalty.
        pub base: u32,
        /// After the penalty multiplier.
        pub effective: u32,
        /// Reserved for warmup, off the top.
        pub warmup_reserved: u32,
        /// What campaigns may use.
        pub campaign: u32,
        /// Which cap bound it.
        pub limiting_factor: LimitingFactor,
    }

    /// Compute one day's allowance.
    ///
    /// `allowance(day) = min(ceiling, start + step × (day − 1)) × penalty`,
    /// then the mailbox and domain caps, then warmup's reservation off the top.
    ///
    /// Every clamp is saturating and the multiplier is applied with an explicit
    /// floor, so no input produces a negative or a wrapped ceiling.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the value is floored and checked positive first — a ceiling that rounds up is not a ceiling — float-to-int `as` saturates, and the try_from falls back to the base allowance"
    )]
    pub fn allowance(inputs: &Inputs) -> Allowance {
        let days_elapsed = inputs.ramp_day.saturating_sub(1);
        let ramped = inputs
            .start
            .saturating_add(inputs.step.saturating_mul(days_elapsed));
        let mut limiting = if ramped < inputs.ceiling {
            LimitingFactor::Ramp
        } else {
            LimitingFactor::None
        };
        let mut base = ramped.min(inputs.ceiling);

        if inputs.mailbox_daily_limit < base {
            base = inputs.mailbox_daily_limit;
            limiting = LimitingFactor::MailboxDailyLimit;
        }
        if let Some(domain_ceiling) = inputs.domain_ceiling
            && domain_ceiling < base
        {
            base = domain_ceiling;
            limiting = LimitingFactor::DomainCeiling;
        }

        let multiplier = inputs.penalty_multiplier.clamp(0.0, 1.0);
        let scaled = f64::from(base) * multiplier;
        let effective = if scaled.is_finite() {
            // `floor` rather than `round`: a ceiling that rounds up is not a
            // ceiling.
            let floored = scaled.floor();
            if floored <= 0.0 {
                0
            } else {
                u32::try_from(floored as i64).unwrap_or(base)
            }
        } else {
            base
        };
        if effective < base {
            limiting = LimitingFactor::PenaltyMultiplier;
        }

        // Warmup is reserved off the top and never counts against the campaign
        // limit: campaigns cannot starve the thing that keeps the mailbox
        // sendable.
        let warmup_reserved = inputs.warmup_reserved.min(effective);
        Allowance {
            base,
            effective,
            warmup_reserved,
            campaign: effective.saturating_sub(warmup_reserved),
            limiting_factor: limiting,
        }
    }

    /// How a re-entry after a pause restarts the ramp.
    ///
    /// **Re-entry is not a reset.** Half the original start, and the panel says
    /// so; the reason goes to the timeline. Coming back at full volume after a
    /// mailbox was paused is how the same pause happens twice.
    #[must_use]
    pub fn restart_after_pause(original_start: u32) -> u32 {
        original_start.checked_div(2).unwrap_or(0).max(1)
    }

    /// `mailbox_allowance.accrual_reason` for a day that sent nothing.
    ///
    /// Written rather than left `null`, and the difference is not cosmetic:
    /// `null` is "no tick has looked at this day", `idle` is "a tick looked and
    /// the mailbox sent nothing". The schema's
    /// `mailbox_allowance_accrual_reason` check treats both as not-accrued, so
    /// only the audit trail can tell them apart — and an operator asking why
    /// their ramp did not advance deserves the second answer.
    pub const ACCRUAL_IDLE: &str = "idle";

    /// `accrual_reason` for a day carrying at least one campaign send.
    pub const ACCRUAL_CAMPAIGN: &str = "campaign_send";

    /// `accrual_reason` for a day carrying warmup mail and no campaign mail.
    pub const ACCRUAL_WARMUP: &str = "warmup_send";

    /// Whether one day accrued a ramp day, and what made it.
    ///
    /// design-ux-flows §2.5.2: *a ramp day accrues on any day the mailbox
    /// completed at least one successful outbound of any class* — and **warmup
    /// mail counts**. That clause is the whole reason this is not simply
    /// "days since connection": without it a mailbox with no warm audience and
    /// no permitted cold volume can never advance and the two-week wait becomes
    /// indefinite. Idle days do not accrue; an idle mailbox does not become
    /// more trustworthy by waiting.
    ///
    /// The return pairs with the schema's
    /// `accrued = (accrual_reason is not null and accrual_reason <> 'idle')`
    /// check, so a caller cannot write a combination the table would reject.
    ///
    /// **Tie-break:** a day with both kinds is attributed to `campaign_send`.
    /// The panel's sentence is "advanced by warmup mail on 4 of those days"
    /// (§2.5.2), so `warmup_send` has to mean *warmup was what carried this
    /// day* — counting a day that also sent campaign mail would overstate what
    /// warmup achieved, which is the kind of flattering arithmetic this
    /// product refuses.
    ///
    /// Negative counts cannot occur — every `mailbox_daily` counter carries a
    /// `>= 0` check — but they are treated as "sent nothing" rather than
    /// trusted, because a corrupt counter must not advance a ramp.
    #[must_use]
    pub const fn accrual(campaign_sent: i32, warmup_sent: i32) -> (bool, &'static str) {
        if campaign_sent > 0 {
            (true, ACCRUAL_CAMPAIGN)
        } else if warmup_sent > 0 {
            (true, ACCRUAL_WARMUP)
        } else {
            (false, ACCRUAL_IDLE)
        }
    }

    /// The measured ramp skip, bounded.
    ///
    /// Starts at **half** the observed sustained rate and never above the
    /// applicable ceiling. Refused entirely where the domain is under 30 days
    /// old, because a new domain's ceiling is lower than anything the mailbox's
    /// history can justify.
    #[must_use]
    pub fn measured_skip(
        observed_sustained_rate: u32,
        mailbox_ceiling: u32,
        domain_ceiling: Option<u32>,
        domain_age_days: i64,
    ) -> (u32, &'static str) {
        const MIN_DOMAIN_AGE_DAYS: i64 = 30;
        if domain_age_days < MIN_DOMAIN_AGE_DAYS {
            return (0, "refused_domain_too_new");
        }
        let halved = observed_sustained_rate.checked_div(2).unwrap_or(0);
        let mut applied = halved;
        let mut bound = "halving";
        if mailbox_ceiling < applied {
            applied = mailbox_ceiling;
            bound = "mailbox_ceiling";
        }
        if let Some(domain_ceiling) = domain_ceiling
            && domain_ceiling < applied
        {
            applied = domain_ceiling;
            bound = "domain_ceiling";
        }
        (applied, bound)
    }
}

// ── the rotation multiplier ladder ──────────────────────────────────────────

/// Rotation weight as a product of named multipliers.
///
/// Replaces the composite score outright. Nothing is summed and nothing is
/// renormalised, so a mailbox with three measured signals cannot read
/// optimistically and receive traffic it has not earned.
pub mod rotation {
    /// One signal, as the ladder sees it.
    #[derive(Debug, Clone, PartialEq)]
    pub struct SignalInput {
        /// The signal's key.
        pub key: String,
        /// Whether it produced a number.
        pub measured: bool,
        /// The number, when it did.
        pub value: Option<f64>,
        /// The threshold that acts.
        pub threshold_action: Option<f64>,
        /// `lower_is_better` | `higher_is_better` | `binary_clear`.
        pub direction: String,
        /// Whether this signal can move the weight at all.
        pub affects_rotation: bool,
        /// Whether it gates rather than reduces.
        pub is_gate: bool,
        /// The multiplier to apply when over threshold. Defaults to
        /// [`DEFAULT_PENALTY`].
        pub penalty_multiplier: Option<f64>,
        /// How many rows the evidence query returns. **Must match the number
        /// the UI renders**; a test asserts it.
        pub evidence_count: Option<i64>,
        /// The evidence query parameters.
        pub evidence_query: serde_json::Value,
    }

    /// The multiplier applied to a signal over its action threshold when the
    /// workspace has not set one. An unmeasured default, not a measurement.
    pub const DEFAULT_PENALTY: f64 = 0.5;

    /// Below this share of signals measured, the weight is not trusted and
    /// rotation falls back to the conservative ramp allowance.
    ///
    /// **Unmeasured never means favourable.**
    pub const COVERAGE_FLOOR: f64 = 0.5;

    /// One rung of the ladder.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Rung {
        /// Render order.
        pub index: i16,
        /// The signal.
        pub signal_key: String,
        /// The multiplier. **`None` means unmeasured** and renders as an em
        /// dash, never as `1.00`.
        pub multiplier: Option<f64>,
        /// Whether this rung gated.
        pub is_gate: bool,
        /// Why it gated.
        pub gate_reason: Option<String>,
        /// `measured` | `no_data`.
        pub signal_state: String,
        /// The value behind the multiplier.
        pub signal_value: Option<f64>,
        /// The threshold it was compared against.
        pub threshold_applied: Option<f64>,
        /// The evidence row count.
        pub evidence_count: Option<i64>,
        /// The evidence query.
        pub evidence_query: serde_json::Value,
    }

    /// The whole computation.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Ladder {
        /// The product of the rungs. Never above 1.0.
        pub weight: f64,
        /// The rungs, in order.
        pub rungs: Vec<Rung>,
        /// How many signals produced a number.
        pub measured_count: i16,
        /// How many there were.
        pub total_count: i16,
        /// Whether coverage was too thin to trust the product.
        pub coverage_floor_applied: bool,
        /// Whether a gate zeroed it.
        pub gate_applied: bool,
        /// Which signal gated.
        pub gate_signal_key: Option<String>,
        /// Why.
        pub gate_reason: Option<String>,
    }

    impl Ladder {
        /// Is this mailbox in rotation at all?
        #[must_use]
        pub fn in_rotation(&self) -> bool {
            self.weight > 0.0
        }

        /// The stated limit, printed on the ladder itself rather than in a
        /// footnote.
        #[must_use]
        pub const fn stated_limit() -> &'static str {
            "These figures come only from what this instance can observe: your own sends, \
             the responses your recipients' servers gave, your warmup pool, and your DNS. \
             Warmup placement measures where your warmup mail lands among the mailboxes in \
             your own pool — it is not a measurement of where your cold email lands at \
             strangers. For that, use a placement test with your own seed mailboxes."
        }
    }

    /// Compute the ladder.
    ///
    /// - A **gate** caps absolutely: weight 0, stated as a gate rather than as
    ///   a deduction, and it stops the walk.
    /// - A signal over its action threshold contributes its penalty multiplier.
    /// - An **unmeasured** signal contributes `None` and is counted against
    ///   coverage. It never contributes `1.00`.
    /// - A signal with `affects_rotation = false` — reply rate is the one that
    ///   matters — is reported and contributes nothing, because demoting a
    ///   mailbox for bad campaign copy confuses reputation with performance.
    #[must_use]
    pub fn compute(signals: &[SignalInput]) -> Ladder {
        let mut rungs = Vec::new();
        let mut weight = 1.0_f64;
        let mut measured = 0_i16;
        let mut total = 0_i16;
        let mut gate_applied = false;
        let mut gate_signal_key = None;
        let mut gate_reason = None;

        for (index, signal) in signals.iter().enumerate() {
            if !signal.affects_rotation {
                continue;
            }
            total = total.saturating_add(1);
            let rung_index = i16::try_from(index).unwrap_or(i16::MAX);

            if !signal.measured {
                rungs.push(Rung {
                    index: rung_index,
                    signal_key: signal.key.clone(),
                    multiplier: None,
                    is_gate: false,
                    gate_reason: None,
                    signal_state: "no_data".to_owned(),
                    signal_value: None,
                    threshold_applied: signal.threshold_action,
                    evidence_count: signal.evidence_count,
                    evidence_query: signal.evidence_query.clone(),
                });
                continue;
            }
            measured = measured.saturating_add(1);

            let over = is_over_threshold(signal);
            if signal.is_gate && over {
                gate_applied = true;
                gate_signal_key = Some(signal.key.clone());
                let reason = format!("{} is over its gate threshold", signal.key);
                gate_reason = Some(reason.clone());
                rungs.push(Rung {
                    index: rung_index,
                    signal_key: signal.key.clone(),
                    multiplier: Some(0.0),
                    is_gate: true,
                    gate_reason: Some(reason),
                    signal_state: "measured".to_owned(),
                    signal_value: signal.value,
                    threshold_applied: signal.threshold_action,
                    evidence_count: signal.evidence_count,
                    evidence_query: signal.evidence_query.clone(),
                });
                weight = 0.0;
                continue;
            }

            let multiplier = if over {
                signal
                    .penalty_multiplier
                    .unwrap_or(DEFAULT_PENALTY)
                    .clamp(0.0, 1.0)
            } else {
                1.0
            };
            weight *= multiplier;
            rungs.push(Rung {
                index: rung_index,
                signal_key: signal.key.clone(),
                multiplier: Some(multiplier),
                is_gate: false,
                gate_reason: None,
                signal_state: "measured".to_owned(),
                signal_value: signal.value,
                threshold_applied: signal.threshold_action,
                evidence_count: signal.evidence_count,
                evidence_query: signal.evidence_query.clone(),
            });
        }

        let coverage = if total > 0 {
            f64::from(measured) / f64::from(total)
        } else {
            0.0
        };
        let coverage_floor_applied = !gate_applied && coverage < COVERAGE_FLOOR;

        Ladder {
            weight: if gate_applied {
                0.0
            } else {
                weight.clamp(0.0, 1.0)
            },
            rungs,
            measured_count: measured,
            total_count: total.max(1),
            coverage_floor_applied,
            gate_applied,
            gate_signal_key,
            gate_reason,
        }
    }

    /// Is a measured signal on the wrong side of its action threshold?
    ///
    /// Direction-aware, because "0.02" is a failure for a bounce rate and a
    /// success for nothing at all. `float_cmp` is denied workspace-wide, so
    /// every comparison here is an inequality — which is also the correct
    /// semantics: a value exactly at the threshold acts.
    fn is_over_threshold(signal: &SignalInput) -> bool {
        let (Some(value), Some(threshold)) = (signal.value, signal.threshold_action) else {
            return false;
        };
        match signal.direction.as_str() {
            "lower_is_better" | "binary_clear" => value >= threshold,
            "higher_is_better" => value < threshold,
            _ => false,
        }
    }

    /// The single worst signal, ranked by severity class.
    ///
    /// This is the `Attention` column: **not an average, not a blend**, so it
    /// can never read healthy while one signal is on fire. Unmeasured signals
    /// are excluded from the ranking outright.
    #[must_use]
    pub fn worst_signal(signals: &[SignalInput]) -> Option<&SignalInput> {
        signals
            .iter()
            .filter(|signal| signal.measured && is_over_threshold(signal))
            .max_by_key(|signal| if signal.is_gate { 2_u8 } else { 1_u8 })
    }
}

// ── the service ─────────────────────────────────────────────────────────────

/// Mailbox use cases.
#[derive(Debug, Clone)]
pub struct MailboxService {
    ctx: AppCtx,
}

/// What connecting a mailbox needs.
#[derive(Clone)]
pub struct ConnectRequest {
    /// The address.
    pub email: String,
    /// The sending domain, when it is one we manage.
    pub domain_id: Option<DomainId>,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// IMAP host. **Mandatory**: reply detection, bounce capture and warmup
    /// rescue all read the mailbox.
    pub imap_host: String,
    /// IMAP port.
    pub imap_port: i32,
    /// `tls` | `starttls` | `none`.
    pub imap_security: String,
    /// IMAP username; defaults to the address.
    pub imap_username: Option<String>,
    /// IMAP password.
    pub imap_password: String,
    /// SMTP host.
    pub smtp_host: String,
    /// SMTP port.
    pub smtp_port: i32,
    /// `tls` | `starttls` | `none`.
    pub smtp_security: String,
    /// SMTP username.
    pub smtp_username: Option<String>,
    /// SMTP password.
    pub smtp_password: String,
    /// Whether the operator opted into plaintext transport.
    pub allow_insecure: bool,
    /// Campaign ceiling.
    pub daily_campaign_limit: Option<i32>,
    /// Labels.
    pub tags: Vec<String>,
    /// How the hosts were found.
    pub discovery_method: Option<discovery::Method>,
}

impl std::fmt::Debug for ConnectRequest {
    /// Never prints either password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("email", &self.email)
            .field("imap_host", &self.imap_host)
            .field("smtp_host", &self.smtp_host)
            .finish_non_exhaustive()
    }
}

impl ConnectRequest {
    /// Validate everything that can be checked without a socket.
    ///
    /// IMAP being mandatory is a correctness requirement rather than a copied
    /// restriction: without it there is no reply detection, no bounce capture
    /// and no warmup rescue, and a mailbox that cannot do those is not a
    /// mailbox this product can operate.
    pub fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.imap_host.trim().is_empty() {
            errors.push(FieldError::new(
                "/imap/host",
                "imap_required",
                "IMAP is required: reply detection, bounce capture and warmup all read \
                 the mailbox.",
            ));
        }
        if !(1..=65_535).contains(&self.imap_port) {
            errors.push(FieldError::new(
                "/imap/port",
                "out_of_range",
                "A port is between 1 and 65535.",
            ));
        }
        if !(1..=65_535).contains(&self.smtp_port) {
            errors.push(FieldError::new(
                "/smtp/port",
                "out_of_range",
                "A port is between 1 and 65535.",
            ));
        }
        for (pointer, security, host) in [
            (
                "/imap/security",
                self.imap_security.as_str(),
                self.imap_host.as_str(),
            ),
            (
                "/smtp/security",
                self.smtp_security.as_str(),
                self.smtp_host.as_str(),
            ),
        ] {
            if security == "none" && !(self.allow_insecure && is_private_host(host)) {
                errors.push(FieldError::new(
                    pointer,
                    "insecure_transport_refused",
                    "Plaintext transport is only permitted against a private-range host, \
                     and only with an explicit opt-in.",
                ));
            }
        }
        if self.imap_password.is_empty() {
            errors.push(FieldError::new(
                "/imap/password",
                "required",
                "An IMAP password is required.",
            ));
        }
        errors.into_result()
    }
}

/// Does this host look like a private-range address or a local name?
///
/// Deliberately conservative: a name we cannot resolve here is **not** treated
/// as private, so the plaintext opt-in never widens by accident. The real
/// enforcement is the egress guard, which resolves and re-checks.
fn is_private_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return match address {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
        };
    }
    #[allow(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "these are DNS name suffixes, not file extensions; the caller lowercases the host first"
    )]
    {
        host == "localhost" || host.ends_with(".local") || host.ends_with(".internal")
    }
}

impl MailboxService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Connect a generic IMAP/SMTP mailbox.
    ///
    /// Lands in `setup_pending`; the probe is what promotes it. A token that
    /// authenticates but cannot send is the most common silent failure in this
    /// category, so nothing reaches `active` without a probe having said so.
    pub async fn connect_imap(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: &ConnectRequest,
        created_by: Option<UserId>,
    ) -> Result<repo::MailboxRow, DomainError> {
        request.validate()?;
        let email = request.email.trim().to_lowercase();
        let now = self.ctx.now();
        let billing = BillingService::new(self.ctx.clone());

        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;

        if repo::find_by_email(&mut tx, workspace, &email)
            .await
            .map_err(map_db("mailbox"))?
            .is_some()
        {
            return Err(DomainError::whole_request(
                "mailbox_exists",
                "That address is already connected in this workspace.",
            ));
        }

        // ── the plan's mailbox ceiling ──────────────────────────────────────
        //
        // Read on `tx`, the same transaction the insert runs in, so two
        // operators pasting credentials at once cannot both see room for the
        // last slot. Unlimited on every paid tier — the ceiling exists to catch
        // credential-stuffing patterns, not to sell capacity — and with billing
        // disabled it is one boolean and no query.
        if billing.enabled() {
            let counts = repo::estate_counts(&mut tx, workspace, now)
                .await
                .map_err(map_db("mailbox"))?;
            let connected = u64::try_from(counts.total.max(0)).unwrap_or(0);
            enforce::mailboxes(&mut tx, true, workspace, now, connected, 1)
                .await
                .map_err(|refusal| {
                    DomainError::whole_request("quota_exceeded", refusal.to_string())
                })?;
        }

        let row = repo::insert(
            &mut tx,
            &repo::NewMailbox {
                id: MailboxId::new(),
                workspace_id: workspace,
                domain_id: request.domain_id,
                provider_tenant_id: None,
                email: email.clone(),
                provider: "imap_smtp".to_owned(),
                sender_first_name: request.sender_first_name.clone(),
                sender_last_name: request.sender_last_name.clone(),
                daily_campaign_limit: request.daily_campaign_limit.unwrap_or(50).clamp(0, 2_000),
                tags: request.tags.clone(),
                connection: repo::ConnectionFacts {
                    imap_host: Some(request.imap_host.clone()),
                    imap_port: Some(request.imap_port),
                    imap_security: Some(request.imap_security.clone()),
                    imap_username: Some(
                        request
                            .imap_username
                            .clone()
                            .unwrap_or_else(|| email.clone()),
                    ),
                    smtp_host: Some(request.smtp_host.clone()),
                    smtp_port: Some(request.smtp_port),
                    smtp_security: Some(request.smtp_security.clone()),
                    smtp_username: Some(
                        request
                            .smtp_username
                            .clone()
                            .unwrap_or_else(|| email.clone()),
                    ),
                    allow_insecure_transport: request.allow_insecure,
                    discovery_method: request
                        .discovery_method
                        .map(|method| method.as_str().to_owned()),
                    ..repo::ConnectionFacts::default()
                },
                created_by,
            },
        )
        .await
        .map_err(map_db("mailbox"))?;

        // The database resolves the host for every provider, including imports.
        // An explicit ID must match the live sending domain it found.
        if request.domain_id.is_some() && request.domain_id != row.domain_id {
            return Err(DomainError::field(
                "/domain_id",
                "domain_mismatch",
                "Choose the sending domain for this address in this workspace or omit the domain ID.",
            ));
        }

        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(row)
    }

    /// The estate.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &repo::MailboxFilter,
    ) -> Result<Vec<repo::MailboxRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::list(&mut conn, workspace, filter)
            .await
            .map_err(map_db("mailbox"))
    }

    /// One mailbox.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
    ) -> Result<repo::MailboxRow, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::find(&mut conn, workspace, id)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))
    }

    /// Apply a patch to one mailbox.
    pub async fn patch(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        patch: &repo::MailboxPatch,
    ) -> Result<repo::MailboxRow, DomainError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        let row = repo::patch(&mut tx, workspace, id, patch)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(row)
    }

    /// Apply one patch across many mailboxes.
    ///
    /// **Blank means unchanged.** The patch type makes "not mentioned" and
    /// "explicitly cleared" different values, so a bulk edit can never wipe two
    /// hundred signatures because a field was left empty — which is exactly
    /// what the parity target does.
    pub async fn patch_bulk(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        ids: &[MailboxId],
        patch: &repo::MailboxPatch,
    ) -> Result<Vec<repo::MailboxRow>, DomainError> {
        if patch.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        let mut updated = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(row) = repo::patch(&mut tx, workspace, *id, patch)
                .await
                .map_err(map_db("mailbox"))?
            {
                updated.push(row);
            }
        }
        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(updated)
    }

    /// Pause a mailbox.
    ///
    /// Sending stops; **rotation routes around it and the campaign does not
    /// pause**. That is the difference between one mailbox having a problem and
    /// an operator's whole outreach stopping.
    pub async fn pause(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        reason: Option<&str>,
        actor: Option<UserId>,
    ) -> Result<repo::MailboxRow, DomainError> {
        self.transition(
            scope,
            workspace,
            id,
            repo::MailboxStatus::Paused,
            Some("operator_paused"),
            reason,
            actor,
        )
        .await
    }

    /// Resume a paused mailbox.
    ///
    /// Refused unless it is actually paused: resuming a mailbox that is in
    /// `needs_reauth` would put it back into rotation with a dead credential.
    pub async fn resume(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        actor: Option<UserId>,
    ) -> Result<repo::MailboxRow, DomainError> {
        self.transition(
            scope,
            workspace,
            id,
            repo::MailboxStatus::Active,
            None,
            Some("operator resumed"),
            actor,
        )
        .await
    }

    /// Retire a mailbox: stop sending, keep receiving, keep history.
    ///
    /// The category's answer to a flagged mailbox is to buy a replacement.
    /// Retiring keeps IMAP connected so replies to already-sent mail still land
    /// in the unified inbox, which is the obligation that refusal creates.
    pub async fn retire(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        reason: &str,
        actor: Option<UserId>,
    ) -> Result<repo::MailboxRow, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        let row = repo::retire(&mut tx, workspace, id, reason, now)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        repo::record_transition(
            &mut tx,
            workspace,
            id,
            "status",
            Some(row.status.as_str()),
            "retired",
            "operator_retired",
            Some(reason),
            &serde_json::json!({}),
            transition_actor_kind(scope),
            actor,
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;
        // Retiring stops sending. That is a mailbox leaving the estate, and a
        // subscriber that tracks capacity has to hear about it.
        emit(
            &mut tx,
            workspace,
            emission_actor_kind(scope),
            &mailbox_emission(
                "mailbox_disconnected",
                &row,
                Some("operator_retired"),
                Some(reason),
            ),
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;
        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(row)
    }

    /// Delete a mailbox, refusing when it has sent mail.
    ///
    /// Retire is offered instead, with the reason. Deleting a mailbox that has
    /// sent means the replies to that mail have nowhere to land.
    pub async fn delete(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        force: bool,
    ) -> Result<(), DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        if !force
            && repo::has_sent(&mut tx, workspace, id)
                .await
                .map_err(map_db("mailbox"))?
        {
            return Err(DomainError::whole_request(
                "resource_in_use",
                "This mailbox has sent mail. Retire it instead: retiring stops sending, \
                 keeps receiving so replies still land, and keeps the history.",
            ));
        }
        if !repo::soft_delete(&mut tx, workspace, id, now)
            .await
            .map_err(map_db("mailbox"))?
        {
            return Err(DomainError::whole_request("not_found", "no such mailbox"));
        }
        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(())
    }

    /// Add a send-as alias.
    pub async fn add_alias(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        email: &str,
        first_name: Option<&str>,
        last_name: Option<&str>,
        created_by: Option<UserId>,
    ) -> Result<repo::AliasRow, DomainError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("alias"))?;
        let row = repo::insert_alias(
            &mut tx,
            MailboxAliasId::new(),
            workspace,
            mailbox,
            &email.trim().to_lowercase(),
            first_name,
            last_name,
            created_by,
        )
        .await
        .map_err(map_db("alias"))?;
        commit(tx).await.map_err(map_db("alias"))?;
        Ok(row)
    }

    /// A mailbox's aliases.
    pub async fn aliases(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<Vec<repo::AliasRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("alias"))?;
        repo::aliases(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("alias"))
    }

    /// Compute and store today's allowance for one mailbox.
    ///
    /// Stored per day so every past ceiling is auditable against what was
    /// actually sent, which is what makes "you sent 11 because the ramp was at
    /// 11" answerable a month later.
    ///
    /// # What advances the ramp
    ///
    /// `ramp_day` is **not** elapsed days since the mailbox was connected. It
    /// is the number of days that accrued, and a day accrues only when the
    /// mailbox actually sent — see [`ramp::accrual`] and design-ux-flows
    /// §2.5.2. Calling this on an idle mailbox therefore writes a row and
    /// leaves the ramp exactly where it was, which is the intended behaviour
    /// and not a no-op: the row is the audit record that the day was examined.
    ///
    /// Idempotent within a day. The row's primary key is
    /// `(mailbox_id, on_date)` and `ramp_day` is derived from the accrued days
    /// *before* `on_date` plus this day's own accrual, so running this twice on
    /// one day rewrites one row with the same `ramp_day` rather than advancing
    /// it. That property is what lets the tick run hourly without inflating
    /// anyone's ramp.
    ///
    /// # Errors
    ///
    /// If the mailbox does not exist, or any read or write fails.
    pub async fn recompute_allowance(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        on_date: NaiveDate,
        domain_ceiling: Option<u32>,
        warmup_reserved: u32,
    ) -> Result<DailyAllowance, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;

        let row = repo::find(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        // Did *this* day accrue? Read the counters the send path maintains
        // rather than assuming, because the whole point of the ramp is that it
        // tracks sending and not the calendar.
        let (campaign_sent, warmup_sent) =
            repo::day_send_counts(&mut tx, workspace, mailbox, on_date)
                .await
                .map_err(map_db("mailbox"))?;
        let (accrued_today, accrual_reason) = ramp::accrual(campaign_sent, warmup_sent);

        // Days before today, plus today's own accrual. Counting the whole table
        // instead would make the answer depend on whether today's row had
        // already been written — see `accrued_ramp_days_before`.
        let accrued_before = repo::accrued_ramp_days_before(&mut tx, workspace, mailbox, on_date)
            .await
            .map_err(map_db("mailbox"))?;
        let accrued = accrued_before.saturating_add(i64::from(accrued_today));
        let weight = repo::current_rotation_weight(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?;

        let inputs = ramp::Inputs {
            ramp_day: u32::try_from(accrued).unwrap_or(u32::MAX).max(1),
            start: DEFAULT_RAMP_START,
            step: DEFAULT_RAMP_STEP,
            ceiling: u32::try_from(row.daily_campaign_limit).unwrap_or(0),
            penalty_multiplier: weight.as_ref().map_or(1.0, |weight| weight.weight),
            mailbox_daily_limit: u32::try_from(row.daily_campaign_limit).unwrap_or(0),
            domain_ceiling,
            warmup_reserved,
        };
        let allowance = ramp::allowance(&inputs);

        repo::upsert_allowance(
            &mut tx,
            workspace,
            mailbox,
            &repo::NewAllowance {
                on_date,
                ramp_day: i32::try_from(inputs.ramp_day).unwrap_or(i32::MAX),
                accrued: accrued_today,
                accrual_reason: Some(accrual_reason.to_owned()),
                ramp_start: i32::try_from(inputs.start).unwrap_or(i32::MAX),
                ramp_step: i32::try_from(inputs.step).unwrap_or(i32::MAX),
                ramp_ceiling: i32::try_from(inputs.ceiling).unwrap_or(i32::MAX),
                penalty_multiplier: inputs.penalty_multiplier,
                base_allowance: i32::try_from(allowance.base).unwrap_or(i32::MAX),
                effective_allowance: i32::try_from(allowance.effective).unwrap_or(i32::MAX),
                warmup_reserved: i32::try_from(allowance.warmup_reserved).unwrap_or(i32::MAX),
                campaign_allowance: i32::try_from(allowance.campaign).unwrap_or(i32::MAX),
                limiting_factor: allowance.limiting_factor.as_str().to_owned(),
            },
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;

        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(DailyAllowance {
            allowance,
            accrued: accrued_today,
            accrual_reason,
            ramp_day: inputs.ramp_day,
        })
    }

    /// Recompute the rotation ladder from the stored health signals.
    pub async fn recompute_rotation(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<rotation::Ladder, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;

        let definitions = repo::signal_definitions(&mut tx, workspace)
            .await
            .map_err(map_db("mailbox"))?;
        let values = repo::signals(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?;

        let inputs: Vec<rotation::SignalInput> = definitions
            .iter()
            .filter(|definition| definition.enabled)
            .map(|definition| {
                let observed = values
                    .iter()
                    .find(|value| value.signal_key == definition.key);
                rotation::SignalInput {
                    key: definition.key.clone(),
                    measured: observed.is_some_and(|value| value.state == "measured"),
                    value: observed.and_then(|value| value.value),
                    threshold_action: definition.threshold_action,
                    direction: definition.direction.clone(),
                    affects_rotation: definition.affects_rotation,
                    is_gate: definition.is_gate,
                    penalty_multiplier: definition.penalty_multiplier,
                    evidence_count: observed.and_then(|value| value.evidence_count),
                    evidence_query: observed.map_or_else(
                        || serde_json::json!({}),
                        |value| value.evidence_query.clone(),
                    ),
                }
            })
            .collect();

        let ladder = rotation::compute(&inputs);

        repo::insert_rotation_weight(
            &mut tx,
            workspace,
            mailbox,
            &repo::NewRotationWeight {
                id: repo::RotationWeightId::new(),
                weight: ladder.weight,
                measured_signal_count: ladder.measured_count,
                total_signal_count: ladder.total_count,
                coverage_floor_applied: ladder.coverage_floor_applied,
                fallback_allowance: ladder
                    .coverage_floor_applied
                    .then_some(i32::try_from(DEFAULT_RAMP_START).unwrap_or(i32::MAX)),
                gate_applied: ladder.gate_applied,
                gate_signal_key: ladder.gate_signal_key.clone(),
                gate_reason: ladder.gate_reason.clone(),
                rungs: ladder
                    .rungs
                    .iter()
                    .map(|rung| repo::NewRotationRung {
                        rung_index: rung.index,
                        signal_key: rung.signal_key.clone(),
                        multiplier: rung.multiplier,
                        is_gate: rung.is_gate,
                        gate_reason: rung.gate_reason.clone(),
                        signal_state: rung.signal_state.clone(),
                        signal_value: rung.signal_value,
                        threshold_applied: rung.threshold_applied,
                        evidence_count: rung.evidence_count,
                        evidence_query: rung.evidence_query.clone(),
                        note: None,
                    })
                    .collect(),
            },
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;

        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(ladder)
    }

    /// The capacity plan for a workspace, from its actual estate.
    ///
    /// `Plan from my estate` mode: an operator who already owns 200 mailboxes
    /// and wants to import them can produce a plan without inventing a target.
    pub async fn capacity_plan(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        target_daily_sends: u32,
        per_mailbox_ceiling: Option<u32>,
        mailboxes_per_domain: Option<u32>,
    ) -> Result<capacity::Plan, DomainError> {
        let now = self.ctx.now();
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        let counts = repo::estate_counts(&mut conn, workspace, now)
            .await
            .map_err(map_db("mailbox"))?;
        Ok(capacity::plan(&capacity::Inputs {
            target_daily_sends,
            per_mailbox_ceiling: per_mailbox_ceiling
                .unwrap_or(capacity::DEFAULT_PER_MAILBOX_CEILING),
            mailboxes_per_domain: mailboxes_per_domain
                .unwrap_or(capacity::DEFAULT_MAILBOXES_PER_DOMAIN),
            existing_mailboxes: u32::try_from(counts.sendable).unwrap_or(u32::MAX),
            existing_domains: u32::try_from(counts.domains).unwrap_or(u32::MAX),
        }))
    }

    /// The capacity strip's counts.
    pub async fn estate_counts(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<repo::EstateCounts, DomainError> {
        let now = self.ctx.now();
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::estate_counts(&mut conn, workspace, now)
            .await
            .map_err(map_db("mailbox"))
    }

    /// A mailbox's readiness gates, with evidence.
    pub async fn readiness(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<Vec<repo::ReadinessStateRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::readiness(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))
    }

    /// A mailbox's health signals.
    pub async fn signals(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<Vec<repo::SignalValueRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::signals(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))
    }

    /// A mailbox's timeline.
    pub async fn timeline(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        limit: i64,
    ) -> Result<Vec<repo::TransitionRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        repo::transitions(&mut conn, workspace, mailbox, limit.clamp(1, 200))
            .await
            .map_err(map_db("mailbox"))
    }

    /// Move a mailbox to a status and record the transition, in one transaction.
    ///
    /// `actor` is the **person** who did it, and is `None` when an API key or a
    /// background sweep did — the caller narrows it with `acting_person`. What
    /// acted is not inferred from that: it comes from `scope`, which carries the
    /// actor the tenancy middleware built from the same principal. The two
    /// cannot disagree, and `None` no longer has to stand for both "a key" and
    /// "the instance".
    async fn transition(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MailboxId,
        status: repo::MailboxStatus,
        reason_code: Option<&str>,
        detail: Option<&str>,
        actor: Option<UserId>,
    ) -> Result<repo::MailboxRow, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        let before = repo::find_for_update(&mut tx, workspace, id)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        if before.retired_at.is_some() || !operator_transition(before.status, status) {
            return Err(DomainError::whole_request(
                "invalid_state_transition",
                "You can pause only active mailboxes and resume only paused mailboxes. Check the mailbox status.",
            ));
        }
        let row = repo::set_status(
            &mut tx,
            workspace,
            id,
            status,
            reason_code,
            &serde_json::json!({ "detail": detail }),
            now,
        )
        .await
        .map_err(map_db("mailbox"))?
        .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        repo::record_transition(
            &mut tx,
            workspace,
            id,
            "status",
            Some(before.status.as_str()),
            status.as_str(),
            reason_code.unwrap_or("operator_action"),
            detail,
            &serde_json::json!({}),
            transition_actor_kind(scope),
            actor,
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;
        // Every status change funnels through here, so this is the one place a
        // usability change can be observed — and the event commits with the
        // status it describes.
        if let Some(event) = connection_event(before.status, status) {
            emit(
                &mut tx,
                workspace,
                emission_actor_kind(scope),
                &mailbox_emission(event, &row, reason_code, detail),
                now,
            )
            .await
            .map_err(map_db("mailbox"))?;
        }
        commit(tx).await.map_err(map_db("mailbox"))?;
        Ok(row)
    }
}

const fn operator_transition(from: repo::MailboxStatus, to: repo::MailboxStatus) -> bool {
    use repo::MailboxStatus::{Active, Paused};
    matches!((from, to), (Active, Paused) | (Paused, Active))
}

/// Can a mailbox in this status send and receive?
const fn is_usable(status: repo::MailboxStatus) -> bool {
    matches!(status, repo::MailboxStatus::Active)
}

/// Which catalogue event, if any, a status change is.
///
/// Only the *crossing* is an event. A mailbox moving from `connection_error` to
/// `needs_reauth` is still broken and firing `mailbox_disconnected` a second
/// time would make the webhook a status poll rather than a notification.
const fn connection_event(
    before: repo::MailboxStatus,
    after: repo::MailboxStatus,
) -> Option<&'static str> {
    match (is_usable(before), is_usable(after)) {
        (false, true) => Some("mailbox_connected"),
        (true, false) => Some("mailbox_disconnected"),
        _ => None,
    }
}

/// One mailbox connection event, ready for [`emit`].
///
/// Carries the address, the status and the reason. **No credential material**,
/// no host, no username: a webhook body travels to an endpoint any workspace
/// member can point anywhere.
fn mailbox_emission(
    event_type: &str,
    row: &repo::MailboxRow,
    reason_code: Option<&str>,
    detail: Option<&str>,
) -> Emission {
    Emission {
        event_type: event_type.to_owned(),
        resource_type: "mailbox".to_owned(),
        resource_id: row.id.as_uuid(),
        campaign_id: None,
        data: serde_json::json!({
            "id": row.id,
            "email": row.email,
            "provider": row.provider,
            "status": row.status.as_str(),
            "reason_code": reason_code,
            "detail": detail,
        }),
        previous: None,
    }
}

/// What the probe's evidence says about a mailbox's connection.
///
/// Deliberately four values and not a boolean. The one that matters is
/// [`ProbeVerdict::Inconclusive`]: a probe that could not run a stage has said
/// nothing, and saying nothing must not move a mailbox in either direction.
/// Treating "did not run" as "failed" would retire working mailboxes on a
/// keyring misconfiguration; treating it as "passed" would let a mailbox reach
/// `active` on evidence that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Every stage through SMTP AUTH ran and passed. The mailbox can
    /// authenticate for both receiving and **sending** — the two are separate
    /// stages precisely because a credential that does one and not the other is
    /// the common silent failure.
    Connected,
    /// A server ran the authentication and rejected the stored credential.
    CredentialRejected,
    /// DNS, the port or TLS failed. Not a credential problem, and it must not
    /// be reported as one.
    Unreachable,
    /// At least one decisive stage did not run. **No status change.**
    Inconclusive,
}

impl ProbeVerdict {
    // A transition records the event. The mailbox holds only the current
    // fault, so a successful probe must clear the previous fault.
    fn reasons(self, stage: Option<repo::ProbeStage>) -> (&'static str, Option<&'static str>) {
        use repo::ProbeStage;
        match (self, stage) {
            (Self::Connected, _) => ("probe_passed", None),
            (Self::CredentialRejected, Some(ProbeStage::SmtpAuth)) => {
                ("smtp_auth_rejected", Some("smtp_auth_failed"))
            }
            (Self::CredentialRejected, _) => ("imap_auth_rejected", Some("imap_auth_failed")),
            (ProbeVerdict::Unreachable, Some(ProbeStage::TlsHandshake)) => {
                ("probe_unreachable", Some("tls_failure"))
            }
            (ProbeVerdict::Unreachable, _) => ("probe_unreachable", Some("imap_unreachable")),
            (Self::Inconclusive, _) => ("probe_inconclusive", None),
        }
    }
}

/// Statuses the probe is allowed to move a mailbox out of.
///
/// `paused` is an operator's decision and a probe does not overrule it;
/// `disconnected` means the provider revoked us and needs a re-auth flow, not a
/// probe; a retired mailbox has stopped sending on purpose.
const fn probe_may_move(status: repo::MailboxStatus) -> bool {
    matches!(
        status,
        repo::MailboxStatus::SetupPending
            | repo::MailboxStatus::Active
            | repo::MailboxStatus::NeedsReauth
            | repo::MailboxStatus::ConnectionError
    )
}

/// The status a verdict implies, or `None` for "leave it alone".
fn verdict_status(row: &repo::MailboxRow, verdict: ProbeVerdict) -> Option<repo::MailboxStatus> {
    if !probe_may_move(row.status) || row.retired_at.is_some() {
        return None;
    }
    match verdict {
        // Nothing conclusive was measured, so nothing is concluded.
        ProbeVerdict::Inconclusive => None,
        ProbeVerdict::Connected => Some(repo::MailboxStatus::Active),
        // An OAuth mailbox whose token is refused needs a consent round trip,
        // which is a different repair than "fix the password" and a different
        // button in the UI.
        ProbeVerdict::CredentialRejected => Some(if row.provider_tenant_id.is_some() {
            repo::MailboxStatus::NeedsReauth
        } else {
            repo::MailboxStatus::ConnectionError
        }),
        ProbeVerdict::Unreachable => Some(repo::MailboxStatus::ConnectionError),
    }
}

/// Move a mailbox to the status the probe's evidence supports.
///
/// **The only path from `setup_pending` to `active`.** `connect_imap` lands
/// every mailbox in `setup_pending` and nothing else promotes it, so a mailbox
/// that reaches `active` has an eight-stage probe row behind it with the
/// server's own words in each stage.
///
/// Returns the status it moved to, or `None` when it left the row alone. Runs
/// on the caller's connection so the transition commits with the probe rows it
/// was concluded from.
///
/// # Errors
///
/// Returns a persistence failure. It never returns a credential.
pub async fn apply_probe_verdict(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    row: &repo::MailboxRow,
    verdict: ProbeVerdict,
    failing_stage: Option<repo::ProbeStage>,
    detail: Option<&str>,
    evidence: &serde_json::Value,
    now: DateTime<Utc>,
) -> Result<Option<repo::MailboxStatus>, DomainError> {
    // The probe did network I/O outside this transaction. A pause or a new
    // credential can make that evidence stale before it reaches this point.
    let current = repo::find_for_update(conn, workspace, row.id)
        .await
        .map_err(map_db("mailbox"))?
        .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
    if current.status_changed_at != row.status_changed_at || current.status != row.status {
        return Ok(None);
    }
    let Some(target) = verdict_status(&current, verdict) else {
        return Ok(None);
    };
    let (reason_code, fault) = verdict.reasons(failing_stage);
    if target == current.status && current.status_reason.as_deref() == fault {
        return Ok(None);
    }

    let updated = repo::set_status(
        conn,
        workspace,
        row.id,
        target,
        fault,
        &serde_json::json!({ "detail": detail, "evidence": evidence }),
        now,
    )
    .await
    .map_err(map_db("mailbox"))?
    .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;

    // A different fault can leave the mailbox in the same state.
    if target == current.status {
        return Ok(None);
    }
    repo::record_transition(
        conn,
        workspace,
        row.id,
        "status",
        Some(row.status.as_str()),
        target.as_str(),
        reason_code,
        detail,
        evidence,
        "system",
        None,
        now,
    )
    .await
    .map_err(map_db("mailbox"))?;

    if let Some(event) = connection_event(row.status, target) {
        emit(
            conn,
            workspace,
            tp_db::repo::event::ActorKind::System,
            &mailbox_emission(event, &updated, Some(reason_code), detail),
            now,
        )
        .await
        .map_err(map_db("mailbox"))?;
    }
    Ok(Some(target))
}

/// The TLS settings outbound mailbox connections use.
///
/// `TP_EXTRA_CA_BUNDLE` **adds to** the webpki roots and never replaces them: an
/// operator with an internal CA needs their CA trusted; they do not need Gmail
/// to stop being trusted. A bundle that was configured but cannot be read is an
/// error rather than a silent fallback to webpki-only, because the fallback
/// produces a handshake failure the operator cannot explain.
///
/// # Errors
///
/// Returns the reason the root store could not be built.
pub async fn mail_tls(config: &crate::config::AppConfig) -> Result<TlsSettings, DomainError> {
    let Some(path) = config.egress.extra_ca_bundle.as_ref() else {
        return TlsSettings::webpki()
            .map_err(|error| DomainError::whole_request("tls_unavailable", error.to_string()));
    };
    let bundle = tokio::fs::read(path).await.map_err(|error| {
        DomainError::whole_request(
            "tls_unavailable",
            format!(
                "TP_EXTRA_CA_BUNDLE points at {} which could not be read: {error}",
                path.display()
            ),
        )
    })?;
    TlsSettings::with_extra_roots(&[bundle])
        .map_err(|error| DomainError::whole_request("tls_unavailable", error.to_string()))
}

/// What one day's [`MailboxService::recompute_allowance`] decided.
///
/// Carries the accrual verdict alongside the numbers because the two answer
/// different questions and only one of them is visible in the arithmetic. The
/// allowance says *how much may go out today*; `accrued` says *whether today
/// moved the ramp*, which the caller cannot infer from a ceiling — a mailbox
/// that sent nothing and a mailbox that sent all day can compute the identical
/// allowance, and conflating them is precisely the mistake that let the ramp
/// sit at day 1 unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct DailyAllowance {
    /// The computed ceilings and which cap bound them.
    pub allowance: ramp::Allowance,
    /// Whether this day accrued a ramp day.
    pub accrued: bool,
    /// The `mailbox_allowance.accrual_reason` written for the day. `idle` when
    /// nothing was sent — see [`ramp::ACCRUAL_IDLE`] for why that is recorded
    /// rather than left null.
    pub accrual_reason: &'static str,
    /// Which ramp day this is, after today's own accrual.
    pub ramp_day: u32,
}

/// Where a fresh mailbox's ramp starts. An unmeasured default.
pub const DEFAULT_RAMP_START: u32 = 5;

/// How much the ramp grows per accrued day. An unmeasured default.
pub const DEFAULT_RAMP_STEP: u32 = 3;

/// How long a healthy mailbox waits between reachability probes.
pub const PROBE_INTERVAL: Duration = Duration::hours(6);

/// How long before an OAuth token's expiry the refresh sweep acts.
pub const OAUTH_REFRESH_LEAD: Duration = Duration::hours(24);

/// When the next probe should happen, given the last outcome.
///
/// A failing mailbox is probed sooner, but never in a tight loop: an operator
/// who has just fixed a password should see the mailbox recover within minutes,
/// and a provider that is throttling us should not be hammered.
#[must_use]
pub fn next_probe_at(now: DateTime<Utc>, consecutive_failures: u32) -> DateTime<Utc> {
    if consecutive_failures == 0 {
        return now + PROBE_INTERVAL;
    }
    let minutes = 5_i64.saturating_mul(1_i64 << consecutive_failures.min(6));
    now + Duration::minutes(minutes.min(PROBE_INTERVAL.num_minutes()))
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
        tp_db::DbError::Conflict { .. } => DomainError::whole_request(
            "mailbox_exists",
            format!("that {resource} already exists in this workspace"),
        ),
        other => DomainError::whole_request("storage_failed", other.to_string()),
    }
}

/// What kind of caller acted, read off the scope rather than guessed.
///
/// `mailbox_status_transition.actor_kind` has permitted `'api_key'` since
/// `migrations/0084_credentials_probes.sql:197`, and until this function
/// nothing ever wrote it. The value was derived as
/// `if actor.is_some() { "user" } else { "system" }`, which was usually right
/// only because attribution used to name an API key's *minter* — so a key
/// always arrived carrying a user id. Once `v1/mailboxes.rs::acting_person`
/// correctly stopped naming an absent person, an API-key pause began arriving
/// with no user id and recording `'system'`: a claim that the instance paused
/// the mailbox, when a caller did.
///
/// The bug underneath is that a null `actor_user_id` means two different
/// things — "an API key acted" and "the instance acted" — and the old
/// expression guessed between them. An inferred fact that is usually right is
/// still inferred, and this is the second time that shape has been caught here.
///
/// [`WorkspaceScope`] carries the actor the tenancy middleware built from the
/// authenticated principal (`Principal::actor`), so the two are separated by
/// construction. Writing `'api_key'` also restores what the null person column
/// gives up: the row still records that a caller paused this mailbox, it just
/// no longer names someone who was not there.
const fn transition_actor_kind(scope: &WorkspaceScope) -> &'static str {
    match scope.actor() {
        Actor::User(_) => "user",
        Actor::ApiKey(_) => "api_key",
        // Background work — the probe sweep, retention, the scheduler.
        //
        // `Anonymous` cannot reach this: a public endpoint (tracking pixel,
        // unsubscribe POST) holds no `WorkspaceScope::authorized` and acts
        // through `Actor::System` for the one write it is permitted. It is
        // folded in here rather than passed through, because the column's CHECK
        // admits only `user | api_key | system | job` and a value that fails
        // the constraint would turn an unreachable case into a failed write.
        Actor::System | Actor::Anonymous => "system",
    }
}

/// The same judgement for the event stream, whose `actor_kind` CHECK
/// (`migrations/0151_event.sql:20`) also admits `api_key`.
///
/// A `mailbox_disconnected` event carried `user` or `system` for the same
/// inferred reason, so a subscriber reconciling its own estate was told the
/// instance had disconnected a mailbox that an operator's automation paused.
const fn emission_actor_kind(scope: &WorkspaceScope) -> ActorKind {
    match scope.actor() {
        Actor::User(_) => ActorKind::User,
        Actor::ApiKey(_) => ActorKind::ApiKey,
        Actor::System | Actor::Anonymous => ActorKind::System,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn pause_and_resume_cannot_bypass_a_mailbox_connection_check() {
        use repo::MailboxStatus::{Active, Paused};
        for &status in repo::MailboxStatus::ALL {
            assert_eq!(operator_transition(status, Paused), status == Active);
            assert_eq!(operator_transition(status, Active), status == Paused);
        }
    }

    #[test]
    fn connection_status_carries_only_current_faults() {
        use repo::ProbeStage;
        assert_eq!(
            ProbeVerdict::Connected.reasons(None),
            ("probe_passed", None)
        );
        for (stage, fault) in [
            (ProbeStage::ImapAuth, "imap_auth_failed"),
            (ProbeStage::SmtpAuth, "smtp_auth_failed"),
        ] {
            assert_eq!(
                ProbeVerdict::CredentialRejected.reasons(Some(stage)).1,
                Some(fault)
            );
        }
        assert_eq!(
            ProbeVerdict::Unreachable
                .reasons(Some(ProbeStage::TlsHandshake))
                .1,
            Some("tls_failure")
        );
        assert_eq!(
            ProbeVerdict::Unreachable
                .reasons(Some(ProbeStage::TcpConnect))
                .1,
            Some("imap_unreachable")
        );
    }

    // ── what acted ──────────────────────────────────────────────────────────

    #[test]
    fn an_api_key_pause_is_recorded_as_an_api_key_and_not_as_the_instance() {
        // The residual the attribution fix left behind. `actor_kind` was
        // `if actor.is_some() { "user" } else { "system" }`, which held only
        // while an API key still named its minter as the acting person; once
        // that stopped, a key's pause recorded `system` — the instance did it —
        // for an act a caller performed. The schema has permitted `api_key`
        // since 0084 and nothing wrote it.
        let workspace = WorkspaceId::new();
        let key =
            WorkspaceScope::authorized(workspace, Actor::ApiKey(tp_domain::ids::ApiKeyId::new()));
        assert_eq!(transition_actor_kind(&key), "api_key");
        assert_eq!(emission_actor_kind(&key), ActorKind::ApiKey);

        let person = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));
        assert_eq!(transition_actor_kind(&person), "user");
        assert_eq!(emission_actor_kind(&person), ActorKind::User);

        // Still `system` for background work, which is the only thing that
        // should ever have claimed it.
        assert_eq!(transition_actor_kind(&WorkspaceScope::system()), "system");
        assert_eq!(
            emission_actor_kind(&WorkspaceScope::system()),
            ActorKind::System
        );
    }

    #[test]
    fn the_kind_comes_from_the_scope_rather_than_from_whether_a_person_is_named() {
        // The distinction the old expression could not make: both of these
        // write a null `actor_user_id`, and they are not the same event.
        let key = WorkspaceScope::authorized(
            WorkspaceId::new(),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
        );
        assert_ne!(
            transition_actor_kind(&key),
            transition_actor_kind(&WorkspaceScope::system()),
            "a caller's automation and the instance itself must not record the same actor_kind"
        );
    }

    #[test]
    fn every_kind_written_is_one_the_column_check_admits() {
        // migrations/0084_credentials_probes.sql:197 —
        // check (actor_kind in ('user','api_key','system','job')). A value
        // outside it does not mis-record, it fails the write.
        const PERMITTED: [&str; 4] = ["user", "api_key", "system", "job"];
        for actor in [
            Actor::User(UserId::new()),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let scope = WorkspaceScope::authorized(WorkspaceId::new(), actor);
            let kind = transition_actor_kind(&scope);
            assert!(
                PERMITTED.contains(&kind),
                "`{kind}` is not a value mailbox_status_transition.actor_kind admits"
            );
        }
    }

    // ── discovery ───────────────────────────────────────────────────────────

    #[test]
    fn a_google_mx_infers_gmail_endpoints() {
        let endpoints = discovery::from_mx("aspmx.l.google.com.").expect("google is in the table");
        assert_eq!(endpoints.imap_host, "imap.gmail.com");
        assert_eq!(endpoints.smtp_host, "smtp.gmail.com");
        assert_eq!(endpoints.esp, Some("google"));
        assert_eq!(endpoints.method, discovery::Method::MxTable);
    }

    #[test]
    fn a_microsoft_mx_infers_office_endpoints() {
        let endpoints =
            discovery::from_mx("acme-com.mail.protection.outlook.com").expect("microsoft");
        assert_eq!(endpoints.imap_host, "outlook.office365.com");
        assert_eq!(endpoints.esp, Some("microsoft"));
    }

    #[test]
    fn an_unknown_mx_infers_nothing_rather_than_guessing_from_the_table() {
        assert!(discovery::from_mx("mx.some-tiny-host.example").is_none());
    }

    #[test]
    fn the_conventional_guess_is_labelled_as_a_probe_not_as_a_fact() {
        // A guess presented as a fact is how two hundred rows fail at once.
        let endpoints = discovery::conventional("acme.com");
        assert_eq!(endpoints.method, discovery::Method::Probe);
        assert_eq!(endpoints.imap_host, "mail.acme.com");
        assert_eq!(endpoints.esp, None);
    }

    #[test]
    fn probe_candidates_cover_the_three_conventional_prefixes() {
        let candidates = discovery::probe_candidates("acme.com");
        assert_eq!(candidates.len(), 3);
        assert!(candidates.iter().any(|(host, _)| host == "mail.acme.com"));
        assert!(candidates.iter().any(|(host, _)| host == "imap.acme.com"));
        assert!(candidates.iter().any(|(host, _)| host == "smtp.acme.com"));
    }

    #[test]
    fn implicit_tls_ports_map_to_tls_and_submission_ports_to_starttls() {
        assert_eq!(discovery::security_for_port(993), "tls");
        assert_eq!(discovery::security_for_port(465), "tls");
        assert_eq!(discovery::security_for_port(587), "starttls");
        assert_eq!(discovery::security_for_port(143), "starttls");
    }

    // ── bulk parsing ────────────────────────────────────────────────────────

    #[test]
    fn the_paste_box_accepts_all_three_separators_provisioning_output_uses() {
        let parsed =
            bulk::parse_pasted("ana@acme.com:hunter2\nbo@acme.com,hunter3\ncam@acme.com hunter4\n");
        assert_eq!(parsed.rows.len(), 3);
        assert!(parsed.rejected.is_empty());
        assert_eq!(parsed.rows[0].email, "ana@acme.com");
        assert_eq!(parsed.rows[2].email, "cam@acme.com");
    }

    #[test]
    fn one_password_populates_both_protocols() {
        // research §A: single-password bulk import is the common case, and
        // making the operator paste it twice is friction with no purpose.
        let parsed = bulk::parse_pasted("ana@acme.com:hunter2");
        let row = &parsed.rows[0];
        assert_eq!(row.imap_password.as_deref(), Some("hunter2"));
        assert_eq!(row.smtp_password.as_deref(), Some("hunter2"));
    }

    #[test]
    fn a_bad_line_is_rejected_by_line_number_without_echoing_its_text() {
        // The line contains a password. A rejection message that quotes it puts
        // the password in a log, an error payload and a screenshot.
        let parsed = bulk::parse_pasted("ana@acme.com:hunter2\nnot-an-address:hunter3\n");
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rejected.len(), 1);
        assert_eq!(parsed.rejected[0].line, 2);
        assert_eq!(parsed.rejected[0].code, "invalid_email");
        assert!(!parsed.rejected[0].detail.contains("hunter3"));
    }

    #[test]
    fn a_parsed_row_never_prints_its_password() {
        let parsed = bulk::parse_pasted("ana@acme.com:hunter2");
        let rendered = format!("{:?}", parsed.rows[0]);
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("has_imap_password"));
    }

    #[test]
    fn blank_lines_and_comments_are_skipped_rather_than_rejected() {
        let parsed = bulk::parse_pasted("\n# a comment\nana@acme.com:hunter2\n\n");
        assert_eq!(parsed.rows.len(), 1);
        assert!(parsed.rejected.is_empty());
    }

    #[test]
    fn the_csv_is_header_driven_so_column_order_does_not_matter() {
        let parsed =
            bulk::parse_csv("first_name,email,password,daily_limit\nAna,ana@acme.com,hunter2,25\n");
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].email, "ana@acme.com");
        assert_eq!(parsed.rows[0].first_name.as_deref(), Some("Ana"));
        assert_eq!(parsed.rows[0].daily_limit, Some(25));
    }

    #[test]
    fn the_minimum_viable_csv_row_is_email_and_password() {
        let parsed = bulk::parse_csv("email,password\nana@acme.com,hunter2\n");
        assert_eq!(parsed.rows.len(), 1);
        assert!(
            parsed.rows[0].imap_host.is_none(),
            "inferred later, not required"
        );
    }

    #[test]
    fn a_daily_limit_above_the_bulk_cap_is_clamped_rather_than_accepted() {
        // Higher values are accepted only through a per-mailbox PATCH, which is
        // friction placed exactly where it belongs.
        let parsed = bulk::parse_csv("email,password,daily_limit\nana@acme.com,x,500\n");
        assert_eq!(parsed.rows[0].daily_limit, Some(bulk::BULK_DAILY_LIMIT_CAP));
    }

    #[test]
    fn a_csv_without_an_email_column_fails_once_rather_than_per_row() {
        let parsed = bulk::parse_csv("address,password\nana@acme.com,x\n");
        assert!(parsed.rows.is_empty());
        assert_eq!(parsed.rejected.len(), 1);
        assert_eq!(parsed.rejected[0].code, "missing_email_column");
    }

    #[test]
    fn separate_protocol_passwords_override_the_shared_one() {
        let parsed =
            bulk::parse_csv("email,password,smtp_password\nana@acme.com,imap-secret,smtp-secret\n");
        assert_eq!(parsed.rows[0].imap_password.as_deref(), Some("imap-secret"));
        assert_eq!(parsed.rows[0].smtp_password.as_deref(), Some("smtp-secret"));
    }

    // ── capacity planning ───────────────────────────────────────────────────

    #[test]
    fn a_target_volume_produces_the_mailbox_and_domain_counts() {
        // The headline improvement: the walkthrough shows the incumbent making
        // the operator do this arithmetic by hand.
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 750,
            per_mailbox_ceiling: 30,
            mailboxes_per_domain: 3,
            existing_mailboxes: 6,
            existing_domains: 2,
        });
        assert_eq!(plan.mailboxes_required, 25);
        assert_eq!(plan.domains_required, 9);
        assert_eq!(plan.mailboxes_to_add, 19);
        assert_eq!(plan.domains_to_add, 7);
        assert_eq!(plan.current_daily_capacity, 180);
    }

    #[test]
    fn the_count_rounds_up_because_a_partial_mailbox_cannot_send() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 31,
            per_mailbox_ceiling: 30,
            ..capacity::Inputs::default()
        });
        assert_eq!(plan.mailboxes_required, 2);
    }

    #[test]
    fn an_exact_multiple_does_not_round_up_by_one() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 60,
            per_mailbox_ceiling: 30,
            ..capacity::Inputs::default()
        });
        assert_eq!(plan.mailboxes_required, 2);
    }

    #[test]
    fn a_target_above_the_estate_ceiling_warns_at_the_moment_it_becomes_true() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 750,
            per_mailbox_ceiling: 30,
            existing_mailboxes: 6,
            ..capacity::Inputs::default()
        });
        assert!(
            plan.warnings
                .contains(&capacity::Warning::TargetExceedsEstateCeiling)
        );
    }

    #[test]
    fn too_many_mailboxes_per_domain_warns_and_names_both_conventions() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 300,
            per_mailbox_ceiling: 30,
            mailboxes_per_domain: 8,
            ..capacity::Inputs::default()
        });
        assert!(
            plan.warnings
                .contains(&capacity::Warning::MailboxesPerDomainHigh)
        );
        let detail = capacity::Warning::MailboxesPerDomainHigh.detail();
        assert!(detail.contains("conventions, not measurements"));
    }

    #[test]
    fn a_zero_ceiling_cannot_produce_a_plan_and_says_so() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 100,
            per_mailbox_ceiling: 0,
            ..capacity::Inputs::default()
        });
        assert_eq!(plan.mailboxes_required, 0);
        assert!(plan.warnings.contains(&capacity::Warning::CeilingIsZero));
    }

    #[test]
    fn a_plan_that_fits_on_one_domain_warns_about_concentration() {
        let plan = capacity::plan(&capacity::Inputs {
            target_daily_sends: 90,
            per_mailbox_ceiling: 30,
            mailboxes_per_domain: 10,
            ..capacity::Inputs::default()
        });
        assert_eq!(plan.domains_required, 1);
        assert!(
            plan.warnings
                .contains(&capacity::Warning::SingleDomainConcentration)
        );
    }

    #[test]
    fn a_zero_target_needs_nothing_and_warns_about_nothing() {
        let plan = capacity::plan(&capacity::Inputs::default());
        assert_eq!(plan.mailboxes_required, 0);
        assert_eq!(plan.domains_required, 0);
        assert!(plan.warnings.is_empty());
    }

    // ── ramp ────────────────────────────────────────────────────────────────

    fn ramp_inputs() -> ramp::Inputs {
        ramp::Inputs {
            ramp_day: 1,
            start: 5,
            step: 3,
            ceiling: 30,
            penalty_multiplier: 1.0,
            mailbox_daily_limit: 50,
            domain_ceiling: None,
            warmup_reserved: 0,
        }
    }

    #[test]
    fn day_one_is_the_start_not_the_start_plus_a_step() {
        let allowance = ramp::allowance(&ramp_inputs());
        assert_eq!(allowance.base, 5);
        assert_eq!(allowance.limiting_factor, ramp::LimitingFactor::Ramp);
    }

    #[test]
    fn the_ramp_climbs_by_a_number_of_emails_and_stops_at_the_ceiling() {
        let mut inputs = ramp_inputs();
        inputs.ramp_day = 6;
        assert_eq!(ramp::allowance(&inputs).base, 20);
        inputs.ramp_day = 100;
        let capped = ramp::allowance(&inputs);
        assert_eq!(capped.base, 30);
        assert_eq!(capped.limiting_factor, ramp::LimitingFactor::None);
    }

    #[test]
    fn the_penalty_multiplier_floors_rather_than_rounds_because_a_ceiling_that_rounds_up_is_not_one()
     {
        let mut inputs = ramp_inputs();
        inputs.ramp_day = 100;
        inputs.penalty_multiplier = 0.5;
        let allowance = ramp::allowance(&inputs);
        assert_eq!(allowance.effective, 15);

        inputs.penalty_multiplier = 0.51;
        // 30 × 0.51 = 15.3, which must floor to 15 rather than round to 15.
        assert_eq!(ramp::allowance(&inputs).effective, 15);
    }

    #[test]
    fn a_gated_mailbox_gets_a_zero_allowance_rather_than_a_small_one() {
        let mut inputs = ramp_inputs();
        inputs.penalty_multiplier = 0.0;
        let allowance = ramp::allowance(&inputs);
        assert_eq!(allowance.effective, 0);
        assert_eq!(allowance.campaign, 0);
    }

    #[test]
    fn warmup_is_reserved_off_the_top_so_campaigns_cannot_starve_it() {
        let mut inputs = ramp_inputs();
        inputs.ramp_day = 100;
        inputs.warmup_reserved = 10;
        let allowance = ramp::allowance(&inputs);
        assert_eq!(allowance.effective, 30);
        assert_eq!(allowance.warmup_reserved, 10);
        assert_eq!(allowance.campaign, 20);
    }

    #[test]
    fn the_domain_ceiling_binds_and_names_itself() {
        let mut inputs = ramp_inputs();
        inputs.ramp_day = 100;
        inputs.domain_ceiling = Some(12);
        let allowance = ramp::allowance(&inputs);
        assert_eq!(allowance.base, 12);
        assert_eq!(
            allowance.limiting_factor,
            ramp::LimitingFactor::DomainCeiling
        );
    }

    #[test]
    fn the_mailbox_limit_binds_and_names_itself() {
        let mut inputs = ramp_inputs();
        inputs.ramp_day = 100;
        inputs.mailbox_daily_limit = 8;
        let allowance = ramp::allowance(&inputs);
        assert_eq!(allowance.base, 8);
        assert_eq!(
            allowance.limiting_factor,
            ramp::LimitingFactor::MailboxDailyLimit
        );
    }

    #[test]
    fn re_entry_after_a_pause_is_not_a_reset() {
        assert_eq!(ramp::restart_after_pause(10), 5);
        assert_eq!(
            ramp::restart_after_pause(1),
            1,
            "never zero, or it can never accrue"
        );
    }

    #[test]
    fn a_measured_ramp_skip_is_halved_and_capped() {
        let (applied, bound) = ramp::measured_skip(80, 30, None, 90);
        assert_eq!(applied, 30);
        assert_eq!(bound, "mailbox_ceiling");

        let (applied, bound) = ramp::measured_skip(40, 100, None, 90);
        assert_eq!(applied, 20, "always half the observed rate");
        assert_eq!(bound, "halving");
    }

    #[test]
    fn a_measured_ramp_skip_is_refused_outright_on_a_domain_under_thirty_days() {
        let (applied, bound) = ramp::measured_skip(200, 100, None, 12);
        assert_eq!(applied, 0);
        assert_eq!(bound, "refused_domain_too_new");
    }

    // ── the rotation ladder ─────────────────────────────────────────────────

    fn signal(key: &str, measured: bool, value: Option<f64>) -> rotation::SignalInput {
        rotation::SignalInput {
            key: key.to_owned(),
            measured,
            value,
            threshold_action: Some(0.05),
            direction: "lower_is_better".to_owned(),
            affects_rotation: true,
            is_gate: false,
            penalty_multiplier: None,
            evidence_count: Some(12),
            evidence_query: serde_json::json!({ "kind": "bounce" }),
        }
    }

    #[test]
    fn a_clean_ladder_is_one_point_zero_and_in_rotation() {
        let ladder = rotation::compute(&[
            signal("hard_bounce_rate", true, Some(0.001)),
            signal("policy_rejection_rate", true, Some(0.0)),
        ]);
        assert_eq!(ladder.weight, 1.0);
        assert!(ladder.in_rotation());
        assert!(!ladder.gate_applied);
    }

    #[test]
    fn a_signal_over_threshold_multiplies_rather_than_subtracting() {
        let ladder = rotation::compute(&[
            signal("hard_bounce_rate", true, Some(0.06)),
            signal("policy_rejection_rate", true, Some(0.0)),
        ]);
        assert_eq!(ladder.weight, rotation::DEFAULT_PENALTY);
        assert_eq!(ladder.rungs[0].multiplier, Some(rotation::DEFAULT_PENALTY));
        assert_eq!(ladder.rungs[1].multiplier, Some(1.0));
    }

    #[test]
    fn an_unmeasured_signal_contributes_none_and_never_one_point_zero() {
        // Treating "we could not measure this" as "this is fine" is the
        // optimism the coverage floor exists to refuse.
        let ladder = rotation::compute(&[signal("complaint_rate", false, None)]);
        assert_eq!(ladder.rungs[0].multiplier, None);
        assert_eq!(ladder.rungs[0].signal_state, "no_data");
        assert_eq!(ladder.measured_count, 0);
    }

    #[test]
    fn thin_coverage_raises_the_floor_flag_rather_than_reporting_a_confident_weight() {
        let ladder = rotation::compute(&[
            signal("a", true, Some(0.0)),
            signal("b", false, None),
            signal("c", false, None),
        ]);
        assert!(ladder.coverage_floor_applied);
        assert_eq!(ladder.measured_count, 1);
        assert_eq!(ladder.total_count, 3);
    }

    #[test]
    fn a_gate_caps_absolutely_and_is_stated_as_a_gate_not_a_deduction() {
        let mut gate = signal("credential_validity", true, Some(1.0));
        gate.is_gate = true;
        gate.threshold_action = Some(1.0);
        let ladder = rotation::compute(&[signal("hard_bounce_rate", true, Some(0.0)), gate]);
        assert_eq!(ladder.weight, 0.0);
        assert!(ladder.gate_applied);
        assert_eq!(
            ladder.gate_signal_key.as_deref(),
            Some("credential_validity")
        );
        assert!(!ladder.in_rotation());
        assert!(ladder.rungs.iter().any(|rung| rung.is_gate));
    }

    #[test]
    fn a_gate_beats_a_coverage_floor_because_it_is_already_a_definite_answer() {
        let mut gate = signal("blocklist_listings", true, Some(1.0));
        gate.is_gate = true;
        gate.threshold_action = Some(1.0);
        let ladder = rotation::compute(&[gate, signal("b", false, None), signal("c", false, None)]);
        assert!(ladder.gate_applied);
        assert!(!ladder.coverage_floor_applied);
    }

    #[test]
    fn reply_rate_is_reported_but_never_moves_the_weight() {
        // Engagement deviation can demote a mailbox because the campaign copy
        // is bad, which confuses reputation with performance.
        let mut reply = signal("warmup_reply_rate", true, Some(0.9));
        reply.affects_rotation = false;
        reply.direction = "higher_is_better".to_owned();
        reply.threshold_action = Some(0.05);
        let ladder = rotation::compute(&[signal("hard_bounce_rate", true, Some(0.0)), reply]);
        assert_eq!(ladder.weight, 1.0);
        assert_eq!(
            ladder.total_count, 1,
            "it is not counted against coverage either"
        );
        assert!(
            ladder
                .rungs
                .iter()
                .all(|rung| rung.signal_key != "warmup_reply_rate")
        );
    }

    #[test]
    fn a_higher_is_better_signal_penalises_when_it_falls_below_its_threshold() {
        let mut auth = signal("auth_pass_rate", true, Some(0.9));
        auth.direction = "higher_is_better".to_owned();
        auth.threshold_action = Some(1.0);
        let ladder = rotation::compute(&[auth]);
        assert_eq!(ladder.weight, rotation::DEFAULT_PENALTY);
    }

    #[test]
    fn every_rung_carries_its_evidence_count_so_the_link_can_be_checked() {
        // The count in the row must equal the number of rows the evidence query
        // returns; the ladder must therefore carry it rather than recompute it.
        let ladder = rotation::compute(&[signal("hard_bounce_rate", true, Some(0.06))]);
        assert_eq!(ladder.rungs[0].evidence_count, Some(12));
        assert_eq!(ladder.rungs[0].evidence_query["kind"], "bounce");
    }

    #[test]
    fn the_stated_limit_is_on_the_ladder_itself_not_in_a_footnote() {
        let limit = rotation::Ladder::stated_limit();
        assert!(limit.contains("your own pool"));
        assert!(limit.contains("not a measurement of where your cold email lands"));
    }

    #[test]
    fn the_attention_column_is_the_single_worst_signal_never_a_blend() {
        let mut gate = signal("credential_validity", true, Some(1.0));
        gate.is_gate = true;
        gate.threshold_action = Some(1.0);
        let signals = vec![
            signal("hard_bounce_rate", true, Some(0.06)),
            gate,
            signal("deferral_rate", false, None),
        ];
        let worst = rotation::worst_signal(&signals).expect("something is wrong here");
        assert_eq!(worst.key, "credential_validity");
    }

    #[test]
    fn an_unmeasured_signal_is_excluded_from_the_attention_ranking() {
        let signals = vec![signal("complaint_rate", false, None)];
        assert!(rotation::worst_signal(&signals).is_none());
    }

    // ── validation ──────────────────────────────────────────────────────────

    fn connect_request() -> ConnectRequest {
        ConnectRequest {
            email: "ana@acme.com".to_owned(),
            domain_id: None,
            sender_first_name: None,
            sender_last_name: None,
            imap_host: "imap.acme.com".to_owned(),
            imap_port: 993,
            imap_security: "tls".to_owned(),
            imap_username: None,
            imap_password: "hunter2".to_owned(),
            smtp_host: "smtp.acme.com".to_owned(),
            smtp_port: 587,
            smtp_security: "starttls".to_owned(),
            smtp_username: None,
            smtp_password: "hunter2".to_owned(),
            allow_insecure: false,
            daily_campaign_limit: None,
            tags: Vec::new(),
            discovery_method: None,
        }
    }

    #[test]
    fn a_well_formed_connection_validates() {
        assert!(connect_request().validate().is_ok());
    }

    #[test]
    fn an_smtp_only_submission_is_refused_because_imap_is_mandatory() {
        let mut request = connect_request();
        request.imap_host = String::new();
        let error = request.validate().expect_err("IMAP is not optional");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.code == "imap_required")
        );
    }

    #[test]
    fn plaintext_is_refused_against_a_public_host_even_with_the_opt_in() {
        let mut request = connect_request();
        request.imap_security = "none".to_owned();
        request.allow_insecure = true;
        let error = request.validate().expect_err("public plaintext is refused");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.code == "insecure_transport_refused")
        );
    }

    #[test]
    fn plaintext_is_permitted_against_a_private_host_with_the_opt_in() {
        let mut request = connect_request();
        request.imap_host = "10.0.0.5".to_owned();
        request.imap_security = "none".to_owned();
        request.allow_insecure = true;
        assert!(request.validate().is_ok());
    }

    #[test]
    fn a_connect_request_never_prints_a_password() {
        let rendered = format!("{:?}", connect_request());
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("ana@acme.com"));
    }

    #[test]
    fn an_out_of_range_port_is_rejected_by_pointer() {
        let mut request = connect_request();
        request.smtp_port = 70_000;
        let error = request.validate().expect_err("ports are 1-65535");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/smtp/port"))
        );
    }

    // ── probe scheduling ────────────────────────────────────────────────────

    #[test]
    fn a_healthy_mailbox_is_probed_on_the_ordinary_interval() {
        let now = Utc::now();
        assert_eq!(next_probe_at(now, 0), now + PROBE_INTERVAL);
    }

    #[test]
    fn a_failing_mailbox_is_probed_sooner_but_never_in_a_tight_loop() {
        let now = Utc::now();
        let first = next_probe_at(now, 1);
        let second = next_probe_at(now, 2);
        assert!(first > now, "never immediately");
        assert!(second > first, "backoff grows");
        assert!(
            next_probe_at(now, 20) <= now + PROBE_INTERVAL,
            "and is capped at the ordinary interval"
        );
    }
}
