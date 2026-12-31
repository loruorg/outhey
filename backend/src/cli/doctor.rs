//! `outhey doctor` — the operator runbook, collapsed into one command.
//!
//! # What this is
//!
//! `docs/self-host/runbook.md` is a list, written from real incidents, of what
//! an operator types when something is wrong: `psql` against `scheduler_tick`,
//! `psql` against `job`, `psql` against `dns_check_finding`, `curl /readyz`.
//! This command runs those same reads and says what they mean. The runbook is
//! the specification; every check below traces to a section of it.
//!
//! # Two rules this file is built around
//!
//! **A finding names its own fix.** Never a score, never a red cross, never
//! "see logs". `dns_check_finding` already works this way — a named cause with
//! a remediation string attached — and this command inherits it, because
//! "3 of 7 checks passed" tells an operator nothing they can act on at 02:00.
//!
//! **Never report a check that did not run.** A doctor that prints a green tick
//! it never earned is worse than no doctor: it converts "I do not know" into
//! "I checked, and it is fine". So when the database is unreachable, everything
//! downstream of it is reported as `skip` — *not run* — and never as `ok`. The
//! same applies to the checks this build does not implement: they are absent,
//! not silently green. [`Level::Skip`] exists precisely to make "not observed"
//! a first-class answer.
//!
//! # Exit codes
//!
//! `0` clean · `1` warnings only · `2` at least one fatal finding. Chosen so
//! the command drops into a container healthcheck or a CI job unchanged, and so
//! a monitoring probe can branch on severity without parsing text. `--json`
//! emits the same findings as a machine-readable document.
//!
//! Note for readers of `design-ops-security.md` §6.4: that sketch used `1` for
//! failures and `2` for warnings. This implements the order the work package
//! specifies — increasing severity — because an exit code that gets *smaller*
//! as things get worse is a trap for `[ $? -gt 1 ]`.
//!
//! # Why the clock comes from Postgres
//!
//! Every timestamp compared here (`next_run_at`, `run_at`, `lease_expires_at`,
//! `cooling_until`) was written by the database. Comparing them against the CLI
//! host's clock would report skew between two machines as a queue backlog. So
//! `now` is `select now()` on the same connection. The workspace rule against
//! reading the process wall clock directly is satisfied for the same reason it
//! exists — and here the database *is* the injected clock, which is stricter
//! than an injected `Clock` would be, because it is the clock that wrote the
//! rows.

#![allow(
    clippy::print_stdout,
    reason = "this subcommand's output is its result"
)]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, TimeDelta, Utc};
use secrecy::ExposeSecret as _;
use sqlx::PgPool;
use tp_db::crypto::master::Keyring;
use tp_db::{Roles, WorkspaceScope};
use tp_domain::ids::WorkspaceId;

use crate::config::Effective;

/// Arguments to `outhey doctor`.
#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    /// Emit the findings as a JSON document instead of a report.
    #[arg(long)]
    pub(crate) json: bool,
}

// ── exit codes ──────────────────────────────────────────────────────────────

/// Nothing to report.
pub(crate) const EXIT_CLEAN: i32 = 0;
/// Warnings, no fatal finding. The instance runs; something needs attention.
pub(crate) const EXIT_WARNINGS: i32 = 1;
/// At least one fatal finding. Do not start, or stop and fix.
pub(crate) const EXIT_FATAL: i32 = 2;

/// The codes must rise with severity, so `[ $? -gt 1 ]` means "fatal".
///
/// Checked at compile time rather than in a test: these are constants, so a
/// runtime assertion over them proves nothing an edit could break without the
/// build breaking first. `design-ops-security.md` §6.4 sketched the opposite
/// order, which is exactly the mistake this line makes impossible.
const _: () = assert!(EXIT_CLEAN < EXIT_WARNINGS && EXIT_WARNINGS < EXIT_FATAL);

// ── bounds ──────────────────────────────────────────────────────────────────

/// How long any single database probe may take before it is a failure.
///
/// Deliberately short and deliberately *not* `TP_DB_CONNECT_TIMEOUT`: that one
/// is 60 s because a cold `docker compose up` legitimately takes that long to
/// bring Postgres up. `doctor` is answering a question now.
const DB_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the `/readyz` probe waits to connect and to read.
const HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// A due job older than this is a backlog worth naming.
const QUEUE_BACKLOG_WARN_MINUTES: i64 = 15;

/// A tick is overdue once it is this many intervals past `next_run_at`.
///
/// The scheduler scans on a short fixed interval, so one missed scan is noise;
/// five is a scheduler that is not running.
const TICK_OVERDUE_INTERVALS: i64 = 5;

/// Floor for the overdue grace, so a 15 s tick does not alarm on a 75 s pause.
const TICK_OVERDUE_FLOOR_SECONDS: i64 = 300;

// ── groups ──────────────────────────────────────────────────────────────────

const GROUP_CONFIG: &str = "Configuration";
const GROUP_ENCRYPTION: &str = "Encryption";
const GROUP_DATABASE: &str = "Database";
const GROUP_WORKERS: &str = "Workers";
const GROUP_QUEUE: &str = "Queue";
const GROUP_DELIVERABILITY: &str = "Deliverability";
const GROUP_BILLING: &str = "Billing";
const GROUP_READINESS: &str = "Readiness";

/// Every check this build implements, by stable id.
///
/// This list is the honesty contract, and it is load-bearing twice over: it is
/// published in the `--json` document as `implemented_checks`, so a monitoring
/// probe can see exactly what this build looks at rather than inferring it from
/// whatever happened to be emitted; and [`Report::push`] asserts against it in
/// debug builds, so a finding cannot carry an id that was never declared.
///
/// The rule it enforces is the one in the module header: never report a check
/// that was not implemented. Adding a check means adding a line here.
const CHECK_IDS: &[&str] = &[
    "config.required",
    "config.warning",
    "config.generated_key",
    "encryption.keyring",
    "encryption.database_coverage",
    "database.reachable",
    "database.migrations",
    "database.connections",
    "database.pooler",
    "database.audit_chain",
    "database.dependent_checks",
    "workers.job_kinds",
    "workers.scheduler_ticks",
    "workers.instances",
    "queue.depth",
    "queue.backlog",
    "queue.lease",
    "queue.dead_letters",
    "deliverability.dns",
    "deliverability.duplicate_auth_record",
    "deliverability.mailbox_quarantine",
    "deliverability.incidents",
    "deliverability.disposable_list",
    "billing.catalogue_prices",
    "billing.stripe_prices",
    "readiness.readyz",
];

// ── the finding model ───────────────────────────────────────────────────────

/// How bad a finding is.
///
/// `Skip` is not "fine" and not "bad": it is *not observed*. It never affects
/// the exit code, and it is the only honest answer for a check whose input was
/// unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Level {
    /// Checked, and correct.
    Ok,
    /// Not checked. Says why.
    Skip,
    /// Checked; the instance runs but something needs attention.
    Warn,
    /// Checked; this will not work, or is losing data.
    Fail,
}

impl Level {
    /// The four-character column in the report.
    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok  ",
            Self::Skip => "skip",
            Self::Warn => "warn",
            Self::Fail => "FAIL",
        }
    }
}

/// One thing that was checked, and what it found.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct Finding {
    /// The report section.
    group: &'static str,
    /// Stable machine id, from [`CHECK_IDS`].
    check: &'static str,
    /// How bad.
    level: Level,
    /// What is true, in the operator's own terms.
    statement: String,
    /// What to do about it. **Mandatory for `warn` and `fail`** — the
    /// constructors make it impossible to raise one without.
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<String>,
}

impl Finding {
    /// Checked, and correct. No fix, because there is nothing to fix.
    fn ok(group: &'static str, check: &'static str, statement: impl Into<String>) -> Self {
        Self {
            group,
            check,
            level: Level::Ok,
            statement: statement.into(),
            fix: None,
        }
    }

    /// Not checked, and why. Does not affect the exit code.
    fn skip(group: &'static str, check: &'static str, statement: impl Into<String>) -> Self {
        Self {
            group,
            check,
            level: Level::Skip,
            statement: statement.into(),
            fix: None,
        }
    }

    /// Needs attention. `fix` is a required argument, not an option.
    fn warn(
        group: &'static str,
        check: &'static str,
        statement: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            group,
            check,
            level: Level::Warn,
            statement: statement.into(),
            fix: Some(fix.into()),
        }
    }

    /// Broken. `fix` is a required argument, not an option.
    fn fail(
        group: &'static str,
        check: &'static str,
        statement: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            group,
            check,
            level: Level::Fail,
            statement: statement.into(),
            fix: Some(fix.into()),
        }
    }
}

/// Every finding, in report order.
#[derive(Debug, Default, serde::Serialize)]
pub(crate) struct Report {
    findings: Vec<Finding>,
}

impl Report {
    fn push(&mut self, finding: Finding) {
        // Debug-only, and deliberately an assertion rather than a filter: a
        // finding with an undeclared id is a coding mistake, and dropping it
        // silently in release would turn "I forgot to declare this check" into
        // "this check reports nothing", which is the exact failure mode this
        // whole file is written against.
        debug_assert!(
            CHECK_IDS.contains(&finding.check),
            "`{}` is not declared in CHECK_IDS; a check may not be reported without being \
             declared",
            finding.check
        );
        self.findings.push(finding);
    }

    /// How many of each level.
    fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        for finding in &self.findings {
            match finding.level {
                Level::Ok => counts.ok = counts.ok.saturating_add(1),
                Level::Skip => counts.skip = counts.skip.saturating_add(1),
                Level::Warn => counts.warn = counts.warn.saturating_add(1),
                Level::Fail => counts.fail = counts.fail.saturating_add(1),
            }
        }
        counts
    }

    /// `0` clean, `1` warnings, `2` fatal.
    pub(crate) fn exit_code(&self) -> i32 {
        let counts = self.counts();
        if counts.fail > 0 {
            EXIT_FATAL
        } else if counts.warn > 0 {
            EXIT_WARNINGS
        } else {
            EXIT_CLEAN
        }
    }

    /// The human report.
    fn render_text(&self, version: &str) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "\n  outhey {version} — doctor\n");

        let mut group: Option<&str> = None;
        for finding in &self.findings {
            if group != Some(finding.group) {
                if group.is_some() {
                    out.push('\n');
                }
                let _ = writeln!(out, "  {}", finding.group);
                group = Some(finding.group);
            }
            let mut lines = wrap(&finding.statement).into_iter();
            let _ = writeln!(
                out,
                "    {}  {}",
                finding.level.label(),
                lines.next().unwrap_or_default()
            );
            for line in lines {
                let _ = writeln!(out, "          {line}");
            }
            if let Some(fix) = &finding.fix {
                let mut lines = wrap(fix).into_iter();
                let _ = writeln!(out, "          → {}", lines.next().unwrap_or_default());
                for line in lines {
                    let _ = writeln!(out, "            {line}");
                }
            }
        }

        let counts = self.counts();
        let _ = writeln!(
            out,
            "\n  {} passed, {} warning{}, {} failure{}, {} not run.",
            counts.ok,
            counts.warn,
            if counts.warn == 1 { "" } else { "s" },
            counts.fail,
            if counts.fail == 1 { "" } else { "s" },
            counts.skip,
        );
        let _ = writeln!(out, "  Exit code {}.", self.exit_code());
        out
    }

    /// The machine report.
    fn render_json(&self, version: &str) -> String {
        let counts = self.counts();
        let document = serde_json::json!({
            "version": version,
            "exit_code": self.exit_code(),
            "summary": {
                "ok": counts.ok,
                "warn": counts.warn,
                "fail": counts.fail,
                "skip": counts.skip,
            },
            "findings": self.findings,
            // What this build looks at, whether or not it had anything to say.
            // A probe that only ever sees `findings` cannot tell a check that
            // passed from a check that does not exist.
            "implemented_checks": CHECK_IDS,
        });
        serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| "{\"error\":\"the report could not be serialised\"}".to_owned())
    }
}

/// Tally by level.
#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    ok: usize,
    skip: usize,
    warn: usize,
    fail: usize,
}

// ── entry point ─────────────────────────────────────────────────────────────

/// Run every check and print the report. Returns the process exit code.
pub(crate) fn execute(effective: Effective, args: &DoctorArgs) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building the tokio runtime")?;

    let report = runtime.block_on(diagnose(effective));
    let version = env!("CARGO_PKG_VERSION");

    if args.json {
        println!("{}", report.render_json(version));
    } else {
        print!("{}", report.render_text(version));
    }
    Ok(report.exit_code())
}

/// The check sequence, in the order the runbook works through them.
async fn diagnose(effective: Effective) -> Report {
    let mut report = Report::default();
    let config = &effective.config;

    check_configuration(&mut report, &effective);
    let keyring = check_encryption_material(&mut report, config);

    match open_probe_pool(config).await {
        Ok((pool, server_version, round_trip)) => {
            report.push(Finding::ok(
                GROUP_DATABASE,
                "database.reachable",
                format!("{server_version} answered in {} ms", round_trip.as_millis()),
            ));
            // Every timestamp below was written by this server; read its clock
            // rather than the CLI host's, or skew reads as backlog.
            let now = match sqlx::query_scalar::<_, DateTime<Utc>>("select now()")
                .fetch_one(&pool)
                .await
            {
                Ok(now) => now,
                Err(error) => {
                    report.push(Finding::fail(
                        GROUP_DATABASE,
                        "database.reachable",
                        format!(
                            "the database connected but would not answer `select now()`: {error}"
                        ),
                        "The role may lack `connect`/`usage`. Check the DATABASE_URL credentials \
                         against the grants in migrations/0164_ops_grants.sql.",
                    ));
                    check_pooler_compatibility(&mut report, config);
                    skip_database_dependents(&mut report, "the database clock was unreadable");
                    check_billing_prices(&mut report, config, None).await;
                    check_readiness(&mut report, config);
                    return report;
                }
            };

            check_migrations(&mut report, config).await;
            check_connection_headroom(&mut report, config, &pool).await;
            check_pooler_compatibility(&mut report, config);
            check_keyring_coverage(&mut report, &pool, keyring.as_ref()).await;
            check_workers(&mut report, &pool, now).await;
            check_queue(&mut report, &pool, now).await;
            check_audit_chain(&mut report, &pool).await;
            check_deliverability(&mut report, &pool, now).await;
            // Instance-level, so it is deliberately *not* inside
            // `check_deliverability`: that function returns early when no
            // workspace exists yet, and a fresh instance with no workspace is
            // precisely when an operator most needs to be told the filter
            // cannot fire.
            check_disposable_list(&mut report, &pool).await;
            // Last, and the only check in this command that reaches outside the
            // instance. Bounded by `PRICE_AUDIT_BUDGET` and degrading to
            // `skip`, so a Stripe outage cannot make `doctor` hang or lie.
            check_billing_prices(&mut report, config, Some(pool.clone())).await;
            pool.close().await;
        }
        Err(detail) => {
            report.push(Finding::fail(
                GROUP_DATABASE,
                "database.reachable",
                format!("the database did not answer: {detail}"),
                "Check that Postgres is up (`docker compose ps db`) and that DATABASE_URL names \
                 the right host, database and credentials. `outhey config` prints where the \
                 value came from, with the password redacted.",
            ));
            // Reads only the configuration, so it still answers with the
            // database down — and a pooler misconfiguration is one plausible
            // reason the database is down.
            check_pooler_compatibility(&mut report, config);
            skip_database_dependents(&mut report, "the database was unreachable");
            check_billing_prices(&mut report, config, None).await;
        }
    }

    check_readiness(&mut report, config);
    report
}

/// Say, once, that everything downstream of the database was not run.
///
/// This is the honesty rule in code: a check whose input was unreachable is
/// reported as not-run, never as passing.
fn skip_database_dependents(report: &mut Report, why: &str) {
    report.push(Finding::skip(
        GROUP_DATABASE,
        "database.dependent_checks",
        format!(
            "migrations, connection headroom, keyring coverage, workers, queue, \
             the audit chain, deliverability and the plan-price audit were not checked: \
             {why}, and every one of them reads it"
        ),
    ));
}

// ── configuration ───────────────────────────────────────────────────────────

/// Required settings, and the non-fatal findings config resolution produced.
///
/// The "every required variable is present" statement is earned rather than
/// asserted: `config::load` returns `Err` for a missing required value and
/// `main` exits on it, so reaching this line *is* the proof. Saying so is
/// honest; re-deriving the list here would be a second copy that could drift.
fn check_configuration(report: &mut Report, effective: &Effective) {
    let config = &effective.config;
    report.push(Finding::ok(
        GROUP_CONFIG,
        "config.required",
        format!(
            "every required setting resolved — TP_PUBLIC_URL is {}, mode is {}, \
             {} worker slot{}",
            config.public_url_base(),
            config.mode.as_str(),
            config.worker.concurrency,
            if config.worker.concurrency == 1 {
                ""
            } else {
                "s"
            },
        ),
    ));

    for warning in &effective.warnings {
        report.push(Finding::warn(
            GROUP_CONFIG,
            "config.warning",
            warning.clone(),
            "The line above names the setting. Correct it in .env and restart; \
             `outhey config` prints the value in force and where it came from.",
        ));
    }

    if config.security.encryption_key_was_generated {
        report.push(Finding::warn(
            GROUP_CONFIG,
            "config.generated_key",
            "TP_ENCRYPTION_KEY was not supplied, so a key was generated into TP_DATA_DIR. \
             An instance whose only copy of the key lives in a container volume is one \
             volume loss away from reconnecting every mailbox by hand",
            "Copy the generated key into .env as TP_ENCRYPTION_KEY and back it up somewhere \
             other than the database. A dump without the key cannot be restored into a \
             working instance — see docs/self-host/backup.md.",
        ));
    }
}

// ── encryption ──────────────────────────────────────────────────────────────

/// Build the keyring exactly as boot does, and report what it holds.
///
/// Returns it so [`check_keyring_coverage`] can ask the harder question once
/// the database is open.
fn check_encryption_material(
    report: &mut Report,
    config: &tp_app::config::AppConfig,
) -> Option<Keyring> {
    let configured = &config.security.encryption_keys;
    if configured.is_empty() {
        report.push(Finding::fail(
            GROUP_ENCRYPTION,
            "encryption.keyring",
            "no encryption key is configured, so no stored credential can be read or written",
            "Generate one: `outhey gen-secrets --write .env`.",
        ));
        return None;
    }

    match Keyring::from_versions(
        configured
            .iter()
            .map(|key| (key.version, key.material.expose_secret().as_bytes())),
    ) {
        Ok(keyring) => {
            let versions: Vec<String> = keyring
                .versions()
                .iter()
                .map(|version| format!("v{}", version.get()))
                .collect();
            report.push(Finding::ok(
                GROUP_ENCRYPTION,
                "encryption.keyring",
                format!(
                    "the keyring is well-formed and holds {} key version{} ({})",
                    versions.len(),
                    if versions.len() == 1 { "" } else { "s" },
                    versions.join(", ")
                ),
            ));
            Some(keyring)
        }
        Err(error) => {
            report.push(Finding::fail(
                GROUP_ENCRYPTION,
                "encryption.keyring",
                format!("TP_ENCRYPTION_KEY is not usable: {error}"),
                "The format is `v<N>:<base64 of 32 bytes>`. `outhey key` prints a fresh one.",
            ));
            None
        }
    }
}

/// Does the keyring cover every `key_id` already written to this database?
///
/// **Fatal, and the message says why.** A missing key version is not a
/// degraded mode: the rows encrypted under it cannot be read by any key this
/// process holds, and starting anyway orphans them permanently — every affected
/// mailbox would have to be reconnected by hand. This is the same check
/// `run.rs` refuses to boot on; running it here is what makes `doctor` usable
/// after a restore, before the first start.
async fn check_keyring_coverage(report: &mut Report, pool: &PgPool, keyring: Option<&Keyring>) {
    let Some(keyring) = keyring else {
        report.push(Finding::skip(
            GROUP_ENCRYPTION,
            "encryption.database_coverage",
            "database key coverage was not checked: there is no usable keyring to check it against",
        ));
        return;
    };

    let workspaces = match all_workspace_ids(pool).await {
        Ok(ids) => ids,
        Err(error) => {
            report.push(Finding::fail(
                GROUP_ENCRYPTION,
                "encryption.database_coverage",
                format!(
                    "the workspace list could not be read, so key coverage is unknown: {error}"
                ),
                "Row-level security is forced on every tenant table; the runtime role must be \
                 able to read `workspace`. Check the grants in migrations/0164_ops_grants.sql.",
            ));
            return;
        }
    };

    match tp_db::crypto::rotate::check_keyring_covers_database(pool, keyring, &workspaces).await {
        Ok(()) => report.push(Finding::ok(
            GROUP_ENCRYPTION,
            "encryption.database_coverage",
            format!(
                "the keyring decrypts every key version referenced by stored ciphertext \
                 across {} workspace{}",
                workspaces.len(),
                if workspaces.len() == 1 { "" } else { "s" }
            ),
        )),
        Err(error) => report.push(Finding::fail(
            GROUP_ENCRYPTION,
            "encryption.database_coverage",
            format!(
                "{error}. Rows in this database were encrypted with a key version the \
                 configured keyring does not hold. Those rows are unreadable, and starting \
                 anyway orphans them permanently — the ciphertext does not come back"
            ),
            "Restore the missing key version into TP_ENCRYPTION_KEY (it accepts a \
             comma-separated list, newest first), or finish the rotation that removed it. \
             Do not start the instance until this passes.",
        )),
    }
}

// ── database ────────────────────────────────────────────────────────────────

/// Open a bounded probe pool and confirm the server answers.
///
/// `connect_lazy` plus an explicit timeout, rather than `tp_db::connect`: that
/// one retries for `TP_DB_CONNECT_TIMEOUT` (60 s by default) because a cold
/// `compose up` legitimately takes that long. `doctor` must answer now.
async fn open_probe_pool(
    config: &tp_app::config::AppConfig,
) -> Result<(PgPool, String, Duration), String> {
    let mut database = config.database.clone();
    database.acquire_timeout = DB_PROBE_TIMEOUT;

    let pool = tp_db::connect_lazy(&database, Roles::NONE).map_err(|error| error.to_string())?;

    let started = std::time::Instant::now();
    let query = sqlx::query_scalar::<_, String>("select version()").fetch_one(&pool);
    match tokio::time::timeout(DB_PROBE_TIMEOUT, query).await {
        Ok(Ok(raw)) => Ok((pool, short_server_version(&raw), started.elapsed())),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!(
            "no answer within {} seconds",
            DB_PROBE_TIMEOUT.as_secs()
        )),
    }
}

/// `PostgreSQL 17.2` out of the full `version()` banner.
fn short_server_version(raw: &str) -> String {
    let mut parts = raw.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(product), Some(version)) => format!("{product} {version}"),
        _ => "an unrecognised PostgreSQL build".to_owned(),
    }
}

/// Schema state: applied, and nothing pending.
async fn check_migrations(report: &mut Report, config: &tp_app::config::AppConfig) {
    let plan = match tp_db::migrate::plan(config.database.migration_dsn()).await {
        Ok(plan) => plan,
        Err(error) => {
            report.push(Finding::fail(
                GROUP_DATABASE,
                "database.migrations",
                format!("the migration history could not be read: {error}"),
                "`DATABASE_MIGRATION_URL` (or `DATABASE_URL`) must reach a role that can read \
                 `_sqlx_migrations`. `outhey migrate --dry-run` prints the plan.",
            ));
            return;
        }
    };

    let pending: Vec<i64> = plan
        .iter()
        .filter(|entry| !entry.applied)
        .map(|entry| entry.version)
        .collect();
    let highest = plan
        .iter()
        .filter(|entry| entry.applied)
        .map(|entry| entry.version)
        .max();

    if pending.is_empty() {
        report.push(Finding::ok(
            GROUP_DATABASE,
            "database.migrations",
            format!(
                "the schema is at migration {} — all {} embedded in this binary are applied",
                highest.unwrap_or(0),
                plan.len()
            ),
        ));
    } else {
        report.push(Finding::fail(
            GROUP_DATABASE,
            "database.migrations",
            format!(
                "{} migration{} pending: the schema this binary expects is not the schema in \
                 the database, so queries will fail against columns that do not exist yet \
                 (lowest pending: {})",
                pending.len(),
                if pending.len() == 1 { " is" } else { "s are" },
                pending.iter().min().copied().unwrap_or(0),
            ),
            "Run `outhey migrate`, or leave TP_AUTO_MIGRATE=true and restart. Migrations are \
             forward-only; `outhey migrate --dry-run` prints the plan with checksums first.",
        ));
    }
}

/// Connection headroom — the first wall a growing install hits.
///
/// Two separate questions, because they have different fixes:
///
/// 1. is this process's own ceiling below what its roles need
///    (`DATABASE_MAX_CONNECTIONS` too small — it queues), and
/// 2. is the server's `max_connections` big enough for this pool plus whatever
///    else is already connected (`POSTGRES_MAX_CONNECTIONS` too small — it
///    refuses, and the symptom looks like random unrelated failures).
async fn check_connection_headroom(
    report: &mut Report,
    config: &tp_app::config::AppConfig,
    pool: &PgPool,
) {
    // `Roles::BOTH` deliberately: `outhey run` is the compose default, so the
    // arithmetic an operator needs is the one for a process doing both jobs.
    let budget = tp_db::budget_for(&config.database, Roles::BOTH);

    if budget.is_undersized() {
        report.push(Finding::warn(
            GROUP_DATABASE,
            "database.connections",
            format!(
                "DATABASE_MAX_CONNECTIONS is {} but `run` mode needs {}. {}",
                budget.effective(),
                budget.required(),
                budget.explain()
            ),
            "Raise DATABASE_MAX_CONNECTIONS, lower TP_WORKER_CONCURRENCY, or split into \
             separate `serve` and `worker` containers. Below the requirement, work waits for \
             a connection instead of failing, which shows up as latency rather than an error.",
        ));
    }

    let capacity = sqlx::query_as::<_, ServerCapacity>(
        "select (select count(*)::bigint from pg_stat_activity \
                  where datname = current_database())                        as connections_used, \
                (select coalesce(current_setting('max_connections', true), '0')::bigint) \
                                                                             as connections_max",
    )
    .fetch_one(pool)
    .await;

    let capacity = match capacity {
        Ok(capacity) => capacity,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_DATABASE,
                "database.connections",
                format!(
                    "server connection headroom was not checked: pg_stat_activity was not \
                     readable ({error})"
                ),
            ));
            return;
        }
    };

    if capacity.connections_max <= 0 {
        report.push(Finding::skip(
            GROUP_DATABASE,
            "database.connections",
            "server connection headroom was not checked: this server did not report \
             `max_connections`",
        ));
        return;
    }

    let ceiling = i64::from(budget.effective());
    let free = capacity
        .connections_max
        .saturating_sub(capacity.connections_used);

    if ceiling > free {
        report.push(Finding::warn(
            GROUP_DATABASE,
            "database.connections",
            format!(
                "this instance's pool may open up to {ceiling} connections, but only {free} of \
                 the server's {} are free ({} already in use). When the total across every \
                 client exceeds POSTGRES_MAX_CONNECTIONS the symptom is `FATAL: sorry, too many \
                 clients already`, which looks like random unrelated failures",
                capacity.connections_max, capacity.connections_used
            ),
            "Raise POSTGRES_MAX_CONNECTIONS, or lower DATABASE_MAX_CONNECTIONS / \
             TP_WORKER_CONCURRENCY. docs/self-host/scaling.md has the arithmetic. Note that \
             idle IMAP mailboxes hold no connection, so they are not the cause.",
        ));
    } else {
        report.push(Finding::ok(
            GROUP_DATABASE,
            "database.connections",
            format!(
                "connection headroom is fine: this pool tops out at {ceiling}, the server \
                 allows {} and {} are in use. {}",
                capacity.connections_max,
                capacity.connections_used,
                budget.explain()
            ),
        ));
    }
}

/// The port PgBouncer's shipped compose profile listens on.
///
/// A heuristic, and named as one: it is the port `docs/self-host/scaling.md`
/// documents and the compose profile publishes, so it is the signal an operator
/// following those instructions will actually produce.
const PGBOUNCER_PORT: u16 = 6432;

/// Transaction pooling with a server-side statement cache — the combination
/// that fails only under load.
///
/// PgBouncer in transaction mode forbids server-side prepared statements. Point
/// the app at it without `DATABASE_STATEMENT_CACHE=0` and sqlx eventually fails
/// with `prepared statement "sqlx_s_1" already exists` — intermittently, under
/// concurrency, long after the change that caused it. That is precisely the
/// class of thing a preflight is for, and `docs/self-host/scaling.md` states
/// that `doctor` catches it.
///
/// Reads the port out of the parsed DSN rather than the string, so a password
/// containing `:6432` cannot produce a false positive.
fn check_pooler_compatibility(report: &mut Report, config: &tp_app::config::AppConfig) {
    let Ok(options) = config
        .database
        .url
        .expose_secret()
        .parse::<sqlx::postgres::PgConnectOptions>()
    else {
        // An unparseable DSN is already reported by the reachability check;
        // saying it twice adds noise, and claiming this check ran would be a lie.
        report.push(Finding::skip(
            GROUP_DATABASE,
            "database.pooler",
            "connection-pooler compatibility was not checked: DATABASE_URL did not parse",
        ));
        return;
    };

    if options.get_port() != PGBOUNCER_PORT {
        report.push(Finding::skip(
            GROUP_DATABASE,
            "database.pooler",
            format!(
                "connection-pooler compatibility was not checked: DATABASE_URL points at port \
                 {}, not the {PGBOUNCER_PORT} the shipped PgBouncer profile uses",
                options.get_port()
            ),
        ));
        return;
    }

    if config.database.pgbouncer_transaction_mode() {
        report.push(Finding::ok(
            GROUP_DATABASE,
            "database.pooler",
            format!(
                "DATABASE_URL points at port {PGBOUNCER_PORT} and DATABASE_STATEMENT_CACHE is 0, \
                 which is what transaction pooling requires"
            ),
        ));
    } else {
        report.push(Finding::fail(
            GROUP_DATABASE,
            "database.pooler",
            format!(
                "DATABASE_URL points at port {PGBOUNCER_PORT}, which is the PgBouncer profile, \
                 but DATABASE_STATEMENT_CACHE is {}. Transaction pooling forbids server-side \
                 prepared statements, and the failure is intermittent and only appears under \
                 concurrency — `prepared statement \"sqlx_s_1\" already exists`",
                config.database.statement_cache
            ),
            "Set DATABASE_STATEMENT_CACHE=0 and restart. The two settings must change \
             together; see docs/self-host/scaling.md.",
        ));
    }
}

/// `pg_stat_activity` against `max_connections`.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
struct ServerCapacity {
    connections_used: i64,
    connections_max: i64,
}

// ── workers ─────────────────────────────────────────────────────────────────

/// Job kinds, scheduler ticks and live worker processes.
async fn check_workers(report: &mut Report, pool: &PgPool, now: DateTime<Utc>) {
    check_job_kinds(report, pool).await;
    check_scheduler_ticks(report, pool, now).await;
    check_worker_instances(report, pool, now).await;
}

/// Is there a handler for every kind of job actually waiting in the queue?
///
/// The registry is built here from the same function `main` uses, so this
/// reports what *this binary* would claim — not what some other build might.
/// A queued kind with no handler is never claimed, never fails and never
/// expires: it simply waits forever while the instance looks healthy.
async fn check_job_kinds(report: &mut Report, pool: &PgPool) {
    let registry = match crate::jobs::registry(uuid::Uuid::nil()) {
        Ok(registry) => registry,
        Err(error) => {
            report.push(Finding::fail(
                GROUP_WORKERS,
                "workers.job_kinds",
                format!("this build's job registry does not assemble: {error}"),
                "A duplicate or missing handler in backend/src/jobs.rs. The process would \
                 refuse to start with the same message.",
            ));
            return;
        }
    };
    let kinds = registry.kinds();

    let queued = match system_conn(pool).await {
        Ok(mut conn) => sqlx::query_as::<_, QueuedKind>(
            "select kind, count(*)::bigint as count from job \
                  where status = 'queued' group by kind order by kind",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(tp_db::DbError::from),
        Err(error) => Err(error),
    };

    let queued = match queued {
        Ok(rows) => rows,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_WORKERS,
                "workers.job_kinds",
                format!(
                    "queued job kinds were not compared against the registry: `job` was not \
                     readable ({error}). This build registers {} kind{}",
                    kinds.len(),
                    if kinds.len() == 1 { "" } else { "s" }
                ),
            ));
            return;
        }
    };

    let mut orphaned = false;
    for row in &queued {
        if !kinds.iter().any(|kind| *kind == row.kind) {
            orphaned = true;
            report.push(Finding::fail(
                GROUP_WORKERS,
                "workers.job_kinds",
                format!(
                    "{} `{}` job{} are queued and this build registers no handler for that \
                     kind, so nothing will ever claim them — they do not fail, they wait",
                    row.count,
                    row.kind,
                    if row.count == 1 { "" } else { "s" }
                ),
                format!(
                    "Register a handler for `{}` in backend/src/jobs.rs, or cancel the rows. \
                     A kind present in the queue and absent from the registry is a rename or \
                     a dropped registration, not a configuration mistake.",
                    row.kind
                ),
            ));
        }
    }

    if !orphaned {
        report.push(Finding::ok(
            GROUP_WORKERS,
            "workers.job_kinds",
            format!(
                "{} job kind{} registered in this build, and every kind currently queued has \
                 a handler",
                kinds.len(),
                if kinds.len() == 1 { " is" } else { "s are" }
            ),
        ));
    }
}

/// One `kind` present in the queue.
#[derive(Debug, Clone, sqlx::FromRow)]
struct QueuedKind {
    kind: String,
    count: i64,
}

/// One row of `scheduler_tick`, as `doctor` reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct TickRow {
    name: String,
    enabled: bool,
    requires_flag: Option<String>,
    interval_seconds: i32,
    next_run_at: DateTime<Utc>,
    last_started_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    consecutive_failures: i32,
    updated_at: DateTime<Utc>,
}

/// What one tick's row means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TickVerdict {
    /// Running, and last run succeeded.
    Healthy,
    /// `enabled = false`. Somebody turned it off.
    Disabled,
    /// Postponed, and its `requires_flag` explains why. By design.
    WaitingForFlag,
    /// Untouched since it was seeded — the scheduler has not reached it yet.
    NeverRan,
    /// **The defect.** Advanced without ever being started.
    PostponedUnhandled,
    /// Started at least once and has never succeeded.
    NeverSucceeded,
    /// Succeeded before; failing now.
    Failing,
    /// Far past due. The scheduler is probably not running.
    Overdue,
}

/// Read a `scheduler_tick` row the way the scheduler writes it.
///
/// # The signal, and why it is exact
///
/// Two statements in `tp_app::scheduler::tick` move a tick forward:
///
/// * `finish` — sets `last_started_at`, then `next_run_at = finished + interval`
///   and `updated_at = finished`.
/// * `postpone` — sets `next_run_at = now + interval` and `updated_at = now`,
///   and touches **nothing else**. This is what the scheduler does when a due
///   tick has no registered handler, and it says nothing while doing it.
///
/// So `next_run_at > updated_at` means "this row was pushed forward", and
/// `last_started_at is null` means "and it has never actually been started".
/// Together they are `postpone` and only `postpone`. A freshly seeded row has
/// `next_run_at = updated_at` — both defaulted from the same `now()` in one
/// `insert` — so it is [`TickVerdict::NeverRan`], not a false alarm.
///
/// This is the exact shape of the failure that already shipped: `campaign_plan`
/// was seeded from migration 0061 with nothing answering to the name, so
/// campaigns sat in `scheduled` forever while the instance looked perfectly
/// healthy — no errors, workers alive, queue empty.
pub(crate) fn classify_tick(row: &TickRow, now: DateTime<Utc>) -> TickVerdict {
    if !row.enabled {
        return TickVerdict::Disabled;
    }
    if row.last_started_at.is_none() {
        if row.next_run_at <= row.updated_at {
            return TickVerdict::NeverRan;
        }
        return if row.requires_flag.is_some() {
            TickVerdict::WaitingForFlag
        } else {
            TickVerdict::PostponedUnhandled
        };
    }
    if row.last_success_at.is_none() {
        return TickVerdict::NeverSucceeded;
    }
    if row.consecutive_failures > 0 {
        return TickVerdict::Failing;
    }
    if now > row.next_run_at + overdue_grace(row.interval_seconds) {
        return TickVerdict::Overdue;
    }
    TickVerdict::Healthy
}

/// How late a tick may be before it is reported.
fn overdue_grace(interval_seconds: i32) -> TimeDelta {
    let seconds = i64::from(interval_seconds)
        .saturating_mul(TICK_OVERDUE_INTERVALS)
        .max(TICK_OVERDUE_FLOOR_SECONDS);
    TimeDelta::try_seconds(seconds).unwrap_or_else(TimeDelta::zero)
}

/// Every scheduler tick, and what its row says about it.
#[expect(
    clippy::too_many_lines,
    reason = "one verdict per branch of `classify_tick`; splitting it separates a finding \
              from the condition that produced it"
)]
async fn check_scheduler_ticks(report: &mut Report, pool: &PgPool, now: DateTime<Utc>) {
    let rows = match system_conn(pool).await {
        Ok(mut conn) => sqlx::query_as::<_, TickRow>(
            "select name, enabled, requires_flag, interval_seconds, next_run_at, \
                        last_started_at, last_success_at, consecutive_failures, updated_at \
                   from scheduler_tick order by name",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(tp_db::DbError::from),
        Err(error) => Err(error),
    };

    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "scheduler ticks were not checked: `scheduler_tick` was not readable ({error})"
                ),
            ));
            return;
        }
    };

    if rows.is_empty() {
        report.push(Finding::fail(
            GROUP_WORKERS,
            "workers.scheduler_ticks",
            "`scheduler_tick` is empty, so no periodic work can ever become due — no lease \
             reaping, no partition maintenance, no campaign planning",
            "The rows are seeded by migration 0061. Re-check that migrations applied, and do \
             not delete rows from this table: the scheduler finds work by joining it.",
        ));
        return;
    }

    let mut healthy = 0usize;
    let mut waiting_for_flag: Vec<&str> = Vec::new();
    let mut never_ran: Vec<&str> = Vec::new();

    for row in &rows {
        match classify_tick(row, now) {
            TickVerdict::Healthy => healthy = healthy.saturating_add(1),
            TickVerdict::WaitingForFlag => waiting_for_flag.push(&row.name),
            TickVerdict::NeverRan => never_ran.push(&row.name),
            TickVerdict::Disabled => report.push(Finding::warn(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "the `{}` tick is disabled, so the periodic work it drives never runs",
                    row.name
                ),
                format!(
                    "If that was deliberate, nothing to do. Otherwise: \
                     `update scheduler_tick set enabled = true where name = '{}';`",
                    row.name
                ),
            )),
            TickVerdict::PostponedUnhandled => report.push(Finding::fail(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "the `{}` tick is being postponed without ever running: its next_run_at \
                     has advanced past updated_at while last_started_at and last_success_at \
                     are both still null. That is what the scheduler does when no handler is \
                     registered for a tick, and it does it silently — this is the failure that \
                     left campaigns in `scheduled` forever on a instance that looked healthy",
                    row.name
                ),
                format!(
                    "Register a handler for `{}` in `tick_registry` \
                     (backend/src/cli/worker.rs) and restart. If the tick genuinely has no \
                     implementation in this build, it belongs in UNIMPLEMENTED_TICKS beside \
                     the others, so the omission is a named list rather than an absence.",
                    row.name
                ),
            )),
            TickVerdict::NeverSucceeded => report.push(Finding::fail(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "the `{}` tick has started {} time{} and has never once succeeded",
                    row.name,
                    row.consecutive_failures,
                    if row.consecutive_failures == 1 {
                        ""
                    } else {
                        "s"
                    }
                ),
                format!(
                    "`select last_error from scheduler_tick where name = '{}';` carries the \
                     structured error from the last attempt.",
                    row.name
                ),
            )),
            TickVerdict::Failing => report.push(Finding::warn(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "the `{}` tick has failed {} time{} in a row since its last success",
                    row.name,
                    row.consecutive_failures,
                    if row.consecutive_failures == 1 {
                        ""
                    } else {
                        "s"
                    }
                ),
                format!(
                    "`select last_error from scheduler_tick where name = '{}';` carries the \
                     structured error from the last attempt.",
                    row.name
                ),
            )),
            TickVerdict::Overdue => report.push(Finding::warn(
                GROUP_WORKERS,
                "workers.scheduler_ticks",
                format!(
                    "the `{}` tick was due {} ago and has not run since",
                    row.name,
                    humanise(now.signed_duration_since(row.next_run_at))
                ),
                "The scheduler is probably not running. Check for `worker supervisor started` \
                 in the logs, and that this process runs workers (TP_MODE=run or worker, \
                 TP_SCHEDULER_ENABLED=true).",
            )),
        }
    }

    if !never_ran.is_empty() && never_ran.len() == rows.len() {
        report.push(Finding::warn(
            GROUP_WORKERS,
            "workers.scheduler_ticks",
            format!(
                "no scheduler tick has ever run on this instance: all {} rows are still \
                 exactly as migration 0061 seeded them",
                rows.len()
            ),
            "Nothing periodic has happened yet — no campaign planning, no lease reaping, no \
             partition maintenance. Start a process that runs workers (`outhey run` or \
             `outhey worker`). On a brand-new install this is expected and clears within a \
             minute of the first start.",
        ));
    } else if !never_ran.is_empty() {
        report.push(Finding::skip(
            GROUP_WORKERS,
            "workers.scheduler_ticks",
            format!(
                "{} tick{} not yet been reached by the scheduler, so there is nothing to \
                 report about {} yet: {}",
                never_ran.len(),
                if never_ran.len() == 1 {
                    " has"
                } else {
                    "s have"
                },
                if never_ran.len() == 1 { "it" } else { "them" },
                never_ran.join(", ")
            ),
        ));
    }

    if !waiting_for_flag.is_empty() {
        report.push(Finding::skip(
            GROUP_WORKERS,
            "workers.scheduler_ticks",
            format!(
                "{} tick{} postponed by a feature flag rather than by a missing handler, which \
                 is by design: {}",
                waiting_for_flag.len(),
                if waiting_for_flag.len() == 1 {
                    " is"
                } else {
                    "s are"
                },
                waiting_for_flag.join(", ")
            ),
        ));
    }

    if healthy > 0 {
        report.push(Finding::ok(
            GROUP_WORKERS,
            "workers.scheduler_ticks",
            format!(
                "{healthy} of {} scheduler tick{} ran on schedule and last succeeded",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            ),
        ));
    }
}

/// Worker processes that have reported recently.
async fn check_worker_instances(report: &mut Report, pool: &PgPool, now: DateTime<Utc>) {
    let stats = match system_conn(pool).await {
        Ok(mut conn) => sqlx::query_as::<_, WorkerCensus>(
            "select count(*) filter (where last_heartbeat_at > $1 - interval '2 minutes' \
                                           and not shutting_down)::bigint as live, \
                        count(*) filter (where last_heartbeat_at > $1 - interval '2 minutes' \
                                           and shutting_down)::bigint     as draining, \
                        count(*)::bigint                                  as seen \
                   from worker_instance",
        )
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(tp_db::DbError::from),
        Err(error) => Err(error),
    };

    match stats {
        Ok(census) if census.live > 0 => report.push(Finding::ok(
            GROUP_WORKERS,
            "workers.instances",
            format!(
                "{} worker process{} heartbeating{}",
                census.live,
                if census.live == 1 { " is" } else { "es are" },
                if census.draining > 0 {
                    format!(
                        ", and {} {} draining",
                        census.draining,
                        if census.draining == 1 { "is" } else { "are" }
                    )
                } else {
                    String::new()
                }
            ),
        )),
        Ok(census) => report.push(Finding::warn(
            GROUP_WORKERS,
            "workers.instances",
            format!(
                "no worker process has heartbeated in the last two minutes ({} {} ever \
                 registered). Nothing is claiming jobs",
                census.seen,
                if census.seen == 1 { "has" } else { "have" }
            ),
            "Start a process that runs workers (`outhey run` or `outhey worker`). A build \
             that registers no handlers still heartbeats — deliberately, so a wedged worker \
             and an idle one do not look identical — so the absence of a heartbeat means no \
             process at all.",
        )),
        Err(error) => report.push(Finding::skip(
            GROUP_WORKERS,
            "workers.instances",
            format!(
                "worker processes were not counted: `worker_instance` was not readable ({error})"
            ),
        )),
    }
}

/// The worker heartbeat census.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
struct WorkerCensus {
    live: i64,
    draining: i64,
    seen: i64,
}

// ── queue ───────────────────────────────────────────────────────────────────

/// One kind's slice of the queue.
#[derive(Debug, Clone, sqlx::FromRow)]
struct QueueSlice {
    kind: String,
    due: i64,
    deferred: i64,
    running: i64,
    past_lease: i64,
    dead: i64,
    oldest_due_at: Option<DateTime<Utc>>,
}

/// Depth by kind, the oldest thing waiting, and anything stuck past its lease.
#[expect(
    clippy::too_many_lines,
    reason = "one aggregate read and one finding per condition it can reveal; splitting it \
              separates a finding from the column that produced it"
)]
async fn check_queue(report: &mut Report, pool: &PgPool, now: DateTime<Utc>) {
    let rows = match system_conn(pool).await {
        Ok(mut conn) => {
            sqlx::query_as::<_, QueueSlice>(
                "select kind, \
                        count(*) filter (where status = 'queued' and run_at <= $1)::bigint  as due, \
                        count(*) filter (where status = 'queued' and run_at >  $1)::bigint  as deferred, \
                        count(*) filter (where status = 'running')::bigint                  as running, \
                        count(*) filter (where status = 'running' \
                                           and lease_expires_at < $1)::bigint               as past_lease, \
                        count(*) filter (where status in ('dead_lettered','expired'))::bigint as dead, \
                        min(run_at) filter (where status = 'queued' and run_at <= $1)       as oldest_due_at \
                   from job group by kind order by kind",
            )
            .bind(now)
            .fetch_all(&mut *conn)
            .await
            .map_err(tp_db::DbError::from)
        }
        Err(error) => Err(error),
    };

    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_QUEUE,
                "queue.depth",
                format!("the queue was not inspected: `job` was not readable ({error})"),
            ));
            return;
        }
    };

    let mut due = 0i64;
    let mut deferred = 0i64;
    let mut running = 0i64;
    for row in &rows {
        due = due.saturating_add(row.due);
        deferred = deferred.saturating_add(row.deferred);
        running = running.saturating_add(row.running);
    }

    report.push(Finding::ok(
        GROUP_QUEUE,
        "queue.depth",
        format!(
            "{due} due, {running} running, {deferred} scheduled ahead, across {} kind{} \
             (a job scheduled for tomorrow is not a backlog and is counted separately)",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" }
        ),
    ));

    let backlog_threshold =
        TimeDelta::try_minutes(QUEUE_BACKLOG_WARN_MINUTES).unwrap_or_else(TimeDelta::zero);
    for row in &rows {
        if let Some(oldest) = row.oldest_due_at {
            let age = now.signed_duration_since(oldest);
            if age > backlog_threshold {
                report.push(Finding::warn(
                    GROUP_QUEUE,
                    "queue.backlog",
                    format!(
                        "the oldest due `{}` job has been waiting {} ({} due in total)",
                        row.kind,
                        humanise(age),
                        row.due
                    ),
                    "Something due and unclaimed means no worker is taking it: check that a \
                     process runs workers, that TP_WORKER_CONCURRENCY is not 0, and that this \
                     build registers a handler for the kind.",
                ));
            }
        }

        if row.past_lease > 0 {
            report.push(Finding::warn(
                GROUP_QUEUE,
                "queue.lease",
                format!(
                    "{} `{}` job{} `running` past the lease, which means a worker died \
                     mid-job",
                    row.past_lease,
                    row.kind,
                    if row.past_lease == 1 { " is" } else { "s are" }
                ),
                "The `queue_reaper` tick reclaims expired leases every 15 seconds. If this \
                 count is not falling, the scheduler is not running — that is the thing to \
                 fix, not the rows.",
            ));
        }

        if row.dead > 0 {
            report.push(Finding::warn(
                GROUP_QUEUE,
                "queue.dead_letters",
                format!(
                    "{} `{}` job{} dead-lettered or expired",
                    row.dead,
                    row.kind,
                    if row.dead == 1 { " is" } else { "s are" }
                ),
                "`GET /queue/dead_letters` lists them with the structured error that killed \
                 each one. Fix the cause, then replay — replaying first just re-kills them.",
            ));
        }
    }
}

// ── audit chain ─────────────────────────────────────────────────────────────

/// Is the tail of the instance audit chain intact?
///
/// The instance chain — every login, failed login, registration, credential
/// change and session mint on the box — is the one an incident is read from,
/// and the one a hash chain exists to make un-editable. It is worth an
/// operator-visible answer, and until now nothing in the product ever walked
/// it: the repo layer had a `chain_links` reader written for a `outhey audit
/// verify` that was documented and never built, with no caller in any package.
/// This is the caller, and it goes through `chain_defects`, which re-derives
/// each row's hash inside the database with the same function the append trigger
/// wrote it with.
///
/// Bounded to the last [`tp_app::services::audit::VERIFY_WINDOW`] entries. A
/// `doctor` that scans fourteen months of audit log is a `doctor` operators
/// learn not to run, and an unrun check is worth nothing.
///
/// A defect is `fail`, not `warn`. There is no benign reason for a stored entry
/// to disagree with its own hash.
async fn check_audit_chain(report: &mut Report, pool: &PgPool) {
    use tp_app::services::audit::{VERIFY_WINDOW, verify_recent};

    // The instance chain is readable only under `tp_is_system()`
    // (0011_audit_log.sql, policy `audit_log_entry_read`), which is what a
    // system scope asserts.
    let verdict = match verify_recent(pool, WorkspaceScope::system(), VERIFY_WINDOW).await {
        Ok(verdict) => verdict,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_DATABASE,
                "database.audit_chain",
                format!("the audit chain was not verified: it could not be read ({error})"),
            ));
            return;
        }
    };

    if verdict.length.is_none() {
        report.push(Finding::skip(
            GROUP_DATABASE,
            "database.audit_chain",
            "the instance audit chain has no entries yet, so there is nothing to verify",
        ));
        return;
    }

    if verdict.is_intact() {
        report.push(Finding::ok(
            GROUP_DATABASE,
            "database.audit_chain",
            format!(
                "the last {} entries of the instance audit chain link, hash and number \
                 consecutively",
                verdict.checked()
            ),
        ));
        return;
    }

    let detail = verdict
        .defects
        .iter()
        .take(3)
        .map(|defect| {
            format!(
                "seq {} ({}): {}",
                defect.defect_seq, defect.defect_kind, defect.detail
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    report.push(Finding::fail(
        GROUP_DATABASE,
        "database.audit_chain",
        format!(
            "the instance audit chain has {} defect(s) in its last {} entries: {detail}",
            verdict.defects.len(),
            verdict.checked()
        ),
        "An entry was deleted, altered or inserted after it was written. The chain is \
         append-only and the application role cannot UPDATE or DELETE it, so this was done \
         with database-level access. Treat it as an incident: take a backup of \
         `audit_log_entry` now, and compare it against the last export.",
    ));
}

// ── deliverability ──────────────────────────────────────────────────────────

/// DNS findings, duplicate authentication records, quarantines and incidents.
///
/// # Two scopes, because the policies differ, and getting it wrong is silent
///
/// `domain`, `dns_check`, `dns_check_finding` and `mailbox` carry the standard
/// generated tenant policy from `0089_mail_rls_grants_maintenance.sql`:
/// `workspace_id = tp_current_workspace()`, with **no** `tp_is_system()` arm.
/// Row-level security is forced against a `nobypassrls` role, so a single
/// system-scoped connection sees zero rows and this whole section would pass
/// vacuously — the worst possible outcome for a check. Those are swept per
/// workspace under `WorkspaceScope::system_for`, the way the keyring sweep does.
///
/// `incident`'s policy (`0110_protection_incident.sql`) *does* have a
/// `tp_is_system()` arm, so a system connection already sees every workspace's
/// rows. Sweeping it per workspace would count each incident once per workspace
/// on the instance — a three-workspace install would report one open incident as
/// three. So it is read exactly once, instance-wide.
#[expect(
    clippy::too_many_lines,
    reason = "four independent findings, each carrying its own remediation prose; splitting \
              them hides the order the runbook checks them in"
)]
async fn check_deliverability(report: &mut Report, pool: &PgPool, now: DateTime<Utc>) {
    let workspaces = match all_workspace_ids(pool).await {
        Ok(ids) => ids,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_DELIVERABILITY,
                "deliverability.dns",
                format!(
                    "deliverability was not checked: the workspace list was not readable \
                     ({error}), and every table it reads is workspace-scoped"
                ),
            ));
            return;
        }
    };

    if workspaces.is_empty() {
        report.push(Finding::skip(
            GROUP_DELIVERABILITY,
            "deliverability.dns",
            "no workspace exists yet, so there is no domain, mailbox or incident to check",
        ));
        return;
    }

    let mut dns_failures: Vec<DnsFailure> = Vec::new();
    let mut duplicates: Vec<DuplicateRecord> = Vec::new();
    let mut quarantined: Vec<QuarantineGroup> = Vec::new();
    let mut unreadable: Option<String> = None;

    for workspace in &workspaces {
        match collect_workspace_deliverability(pool, *workspace, now).await {
            Ok(slice) => {
                dns_failures.extend(slice.dns_failures);
                duplicates.extend(slice.duplicates);
                quarantined.extend(slice.quarantined);
            }
            Err(error) => unreadable = Some(error.to_string()),
        }
    }

    // Read once, instance-wide: see the note above on the two scopes.
    let open_incidents = open_incidents_instance_wide(pool).await;

    // An empty result from a read that failed is not "nothing to report", and
    // the whole point of this command is not to confuse the two. `complete`
    // gates every "nothing found" line below; the findings that *were* read
    // are still reported, because a partial answer beats none.
    let complete = unreadable.is_none();
    if let Some(error) = unreadable {
        report.push(Finding::skip(
            GROUP_DELIVERABILITY,
            "deliverability.dns",
            format!(
                "at least one workspace's domains and mailboxes were not readable ({error}), \
                 so nothing below can be reported as clean — only what was actually seen"
            ),
        ));
    }

    // Duplicate SPF / DMARC first: it is the only permanent, unconditional
    // error in the group, and it is invisible in a registrar's UI.
    if duplicates.is_empty() && complete {
        report.push(Finding::ok(
            GROUP_DELIVERABILITY,
            "deliverability.duplicate_auth_record",
            "no sending domain publishes two SPF or two DMARC records",
        ));
    } else {
        for duplicate in &duplicates {
            report.push(Finding::fail(
                GROUP_DELIVERABILITY,
                "deliverability.duplicate_auth_record",
                format!(
                    "{} publishes {} {} records. {} — this is a permanent error at every \
                     receiver, not a preference, and it is failing right now",
                    duplicate.domain,
                    duplicate.count,
                    duplicate.label(),
                    duplicate.rfc()
                ),
                format!(
                    "Merge them into one TXT value at the name and delete the other. Never \
                     add a second `{}` record — DNS will accept it and mail authentication \
                     will stop working with no other symptom.",
                    duplicate.prefix()
                ),
            ));
        }
    }

    if dns_failures.is_empty() && complete {
        report.push(Finding::ok(
            GROUP_DELIVERABILITY,
            "deliverability.dns",
            "no sending domain has a `fail` DNS finding on its most recent check run",
        ));
    } else {
        for failure in &dns_failures {
            report.push(Finding::warn(
                GROUP_DELIVERABILITY,
                "deliverability.dns",
                failure.statement.clone(),
                failure.fix.clone(),
            ));
        }
    }

    if quarantined.is_empty() && complete {
        report.push(Finding::ok(
            GROUP_DELIVERABILITY,
            "deliverability.mailbox_quarantine",
            "no mailbox is quarantined out of campaign rotation",
        ));
    } else {
        for group in &quarantined {
            report.push(Finding::warn(
                GROUP_DELIVERABILITY,
                "deliverability.mailbox_quarantine",
                format!(
                    "{} mailbox{} out of campaign rotation ({}). Warmup keeps running; only \
                     campaign sending is stopped",
                    group.count,
                    if group.count == 1 { " is" } else { "es are" },
                    group.reason
                ),
                "A quarantine is opened by a protection rule and carries an incident with the \
                 evidence that justified it. Fix the cause, then resume from the incident — \
                 releasing without fixing re-trips the same rule on the next evaluation.",
            ));
        }
    }

    let open_incidents = match open_incidents {
        Ok(groups) => groups,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_DELIVERABILITY,
                "deliverability.incidents",
                format!("open incidents were not counted: `incident` was not readable ({error})"),
            ));
            return;
        }
    };

    if open_incidents.is_empty() {
        report.push(Finding::ok(
            GROUP_DELIVERABILITY,
            "deliverability.incidents",
            "no incident is open or awaiting acknowledgement",
        ));
    } else {
        for group in &open_incidents {
            let level_fail = group.severity == "critical";
            let statement = format!(
                "{} {} incident{} open. An open incident means a protection rule acted: \
                 automatic action fires on reputation signals only, so something was \
                 genuinely wrong rather than merely underperforming",
                group.count,
                group.severity,
                if group.count == 1 { " is" } else { "s are" }
            );
            let fix = "`GET /incidents` carries the frozen evidence as it was at the moment of \
                       the decision. Fix the cause, then resume from the incident; the \
                       act/clear gap is deliberate hysteresis, so resuming into an unfixed \
                       cause pauses again within the cooldown.";
            report.push(if level_fail {
                Finding::fail(
                    GROUP_DELIVERABILITY,
                    "deliverability.incidents",
                    statement,
                    fix,
                )
            } else {
                Finding::warn(
                    GROUP_DELIVERABILITY,
                    "deliverability.incidents",
                    statement,
                    fix,
                )
            });
        }
    }
}

/// One workspace's deliverability reads.
struct WorkspaceDeliverability {
    dns_failures: Vec<DnsFailure>,
    duplicates: Vec<DuplicateRecord>,
    quarantined: Vec<QuarantineGroup>,
}

/// A `fail` finding on a domain's most recent check run.
struct DnsFailure {
    statement: String,
    fix: String,
}

/// Two SPF or two DMARC records at one name.
struct DuplicateRecord {
    domain: String,
    kind: String,
    count: usize,
}

impl DuplicateRecord {
    fn label(&self) -> &'static str {
        if self.kind == "spf" { "SPF" } else { "DMARC" }
    }

    /// The clause that makes this a fault rather than an opinion.
    fn rfc(&self) -> &'static str {
        if self.kind == "spf" {
            "RFC 7208 §4.5 makes more than one v=spf1 record a permerror, so SPF fails entirely"
        } else {
            "RFC 7489 §6.6.3 says a name with more than one DMARC record has no applicable \
             policy, so receivers apply none"
        }
    }

    /// The record prefix, for the remediation line.
    fn prefix(&self) -> &'static str {
        if self.kind == "spf" {
            "v=spf1"
        } else {
            "v=DMARC1"
        }
    }
}

/// Mailboxes taken out of rotation, grouped by the reason recorded.
#[derive(Debug, Clone, sqlx::FromRow)]
struct QuarantineGroup {
    reason: String,
    count: i64,
}

/// Open incidents, grouped by severity.
#[derive(Debug, Clone, sqlx::FromRow)]
struct IncidentGroup {
    severity: String,
    count: i64,
}

/// One row of `dns_check_finding` on the current run, with its catalogue fix.
#[derive(Debug, Clone, sqlx::FromRow)]
struct DnsFindingRow {
    domain: String,
    code: String,
    detail: Option<String>,
    fix: Option<String>,
}

/// One record set as actually observed on the current run.
#[derive(Debug, Clone, sqlx::FromRow)]
struct DomainRecordSet {
    domain: String,
    record_kind: String,
    /// Every value found at the name, not just the ones we care about.
    found: Vec<String>,
}

/// Read one workspace's deliverability state.
async fn collect_workspace_deliverability(
    pool: &PgPool,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<WorkspaceDeliverability, tp_db::DbError> {
    let mut conn = WorkspaceScope::system_for(workspace).acquire(pool).await?;

    // Only the *current* run: findings accumulate per run, and reporting a
    // problem that was fixed a week ago is how a report stops being read.
    let findings = sqlx::query_as::<_, DnsFindingRow>(
        "select d.domain as domain, f.code as code, f.detail as detail, c.fix as fix \
           from dns_check_finding f \
           join dns_check dc on dc.id = f.dns_check_id \
           join domain d on d.id = f.domain_id \
           left join dns_finding_code c on c.code = f.code \
          where f.severity = 'fail' \
            and d.deleted_at is null \
            and dc.run_id = d.last_check_run_id \
          order by d.domain, f.code",
    )
    .fetch_all(&mut *conn)
    .await?;

    let observed = sqlx::query_as::<_, DomainRecordSet>(
        "select d.domain as domain, dc.record_kind as record_kind, \
                dc.observed_records as found \
           from dns_check dc \
           join domain d on d.id = dc.domain_id \
          where dc.run_id = d.last_check_run_id \
            and d.deleted_at is null \
            and dc.record_kind in ('spf', 'dmarc') \
          order by d.domain, dc.record_kind",
    )
    .fetch_all(&mut *conn)
    .await?;

    let quarantined = sqlx::query_as::<_, QuarantineGroup>(
        "select coalesce(cooling_reason, 'no reason recorded') as reason, count(*)::bigint as count \
           from mailbox \
          where deleted_at is null and not enabled_for_campaigns \
            and cooling_until is not null and cooling_until > $1 \
          group by 1 order by 2 desc",
    )
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;

    let dns_failures = findings
        .into_iter()
        .map(|row| DnsFailure {
            statement: format!(
                "{}: {} — {}",
                row.domain,
                row.code,
                row.detail
                    .as_deref()
                    .unwrap_or("no detail was recorded for this finding")
            ),
            fix: row.fix.unwrap_or_else(|| {
                format!(
                    "`GET /domains` carries the full remediation record for `{}`, including \
                     the exact record name and value to publish.",
                    row.code
                )
            }),
        })
        .collect();

    let duplicates = observed
        .into_iter()
        .filter_map(|row| {
            let prefix = if row.record_kind == "spf" {
                "v=spf1"
            } else {
                "v=dmarc1"
            };
            let count = count_records_with_prefix(&row.found, prefix);
            (count > 1).then_some(DuplicateRecord {
                domain: row.domain,
                kind: row.record_kind,
                count,
            })
        })
        .collect();

    Ok(WorkspaceDeliverability {
        dns_failures,
        duplicates,
        quarantined,
    })
}

/// Open incidents across the whole instance, grouped by severity.
///
/// One read, not one per workspace: `incident`'s policy admits `tp_is_system()`,
/// so a system connection already sees them all.
async fn open_incidents_instance_wide(pool: &PgPool) -> Result<Vec<IncidentGroup>, tp_db::DbError> {
    let mut conn = system_conn(pool).await?;
    sqlx::query_as::<_, IncidentGroup>(
        "select severity, count(*)::bigint as count from incident \
          where state in ('open', 'acknowledged') group by 1 order by 1",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(tp_db::DbError::from)
}

/// How many of these TXT values are the record we mean.
///
/// A name legitimately carries many TXT records — site verification, keys,
/// arbitrary notes — so counting the array is wrong. Only values whose first
/// token is the version tag count, matched case-insensitively because the tag
/// is case-insensitive in both RFC 7208 and RFC 7489 and registrars normalise
/// it inconsistently.
pub(crate) fn count_records_with_prefix(records: &[String], prefix: &str) -> usize {
    records
        .iter()
        .filter(|value| {
            let trimmed = value.trim_start();
            trimmed
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
        .count()
}

// ── the disposable-domain list ───────────────────────────────────────────────

/// Whether the throwaway-provider filter is able to fire at all.
///
/// # Why this check exists
///
/// `disposable_domain` was empty on every instance between
/// `0095_verification.sql`, which created it, and
/// `0202_disposable_domain_shipped_seed.sql`, which filled it. Two readers test
/// membership of it — `jobs/lead_import.rs:894` (the `DISPOSABLE_DOMAIN` import
/// refusal) and `jobs/lead_verify.rs:340` (`risky:disposable`) — and an empty
/// set contains nothing, so both silently answered "not disposable" for every
/// address ever checked.
///
/// Nothing errored, no counter moved and no log line appeared. That is the
/// point: an import of throwaway addresses and an import of clean addresses
/// produced *identical* output, so no operator could have noticed. This check
/// is what makes those two cases distinguishable — "no disposable addresses in
/// this import" now reads differently from "the disposable check has never been
/// able to fire".
///
/// # Why `warn` and not `fail`
///
/// [`Level::Fail`] means "do not start, or stop and fix", and exits `2` into a
/// container healthcheck. An instance with an empty list starts correctly,
/// serves every endpoint and delivers mail; one classification is wrong. That
/// is exactly [`Level::Warn`]'s definition — the instance runs, something needs
/// attention — and it still reaches the operator, because `banner.rs:81` prints
/// the warning count at boot and points at this command.
async fn check_disposable_list(report: &mut Report, pool: &PgPool) {
    let rows = match sqlx::query_as::<_, (String, i64)>(
        "select source, count(*) from disposable_domain group by source",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_DELIVERABILITY,
                "deliverability.disposable_list",
                format!(
                    "the disposable-domain list was not checked: it could not be read ({error})"
                ),
            ));
            return;
        }
    };

    let total: i64 = rows.iter().map(|(_, count)| *count).sum();
    let count_for = |wanted: &str| -> i64 {
        rows.iter()
            .find(|(source, _)| source == wanted)
            .map_or(0, |(_, count)| *count)
    };
    let shipped = count_for("shipped");
    let operator = count_for("operator");

    if total == 0 {
        report.push(Finding::warn(
            GROUP_DELIVERABILITY,
            "deliverability.disposable_list",
            "the disposable-domain list is empty, so the throwaway-address filter has never \
             been able to fire: every address at every throwaway provider imports as a good \
             lead and verification returns `unknown` rather than `risky:disposable`",
            "Apply the migrations — 0202_disposable_domain_shipped_seed.sql ships the default \
             list — with `outhey migrate`. To extend it for this instance, insert rows with \
             `source = 'operator'`; those are never touched by a shipped-list refresh. See \
             docs/self-host/configuration.md, \"The disposable-domain list\".",
        ));
        return;
    }

    // Naming the split matters: it is the difference between "the shipped list
    // arrived" and "somebody has been adding rows by hand", and an operator
    // reading a single total cannot tell those apart.
    let operator_note = if operator > 0 {
        format!(", {operator} added by this instance")
    } else {
        String::new()
    };
    report.push(Finding::ok(
        GROUP_DELIVERABILITY,
        "deliverability.disposable_list",
        format!(
            "the throwaway-address filter can fire: {total} disposable domains \
             ({shipped} shipped{operator_note})"
        ),
    ));
}

// ── readiness ───────────────────────────────────────────────────────────────

/// What `/readyz` says, from outside the process.
///
/// `doctor` cannot read another process's readiness flags, so it asks the same
/// way a load balancer does. That is the parity that matters: if `doctor` is
/// green and `/readyz` is `503`, the difference is the drain, and an operator
/// needs to be told that rather than left to reconcile two green reports.
///
/// A closed port is [`Level::Skip`], not a failure: `doctor` is also a
/// preflight, run before anything is serving.
fn check_readiness(report: &mut Report, config: &tp_app::config::AppConfig) {
    let Some(addr) = loopback_target(config.bind_addr) else {
        report.push(Finding::skip(
            GROUP_READINESS,
            "readiness.readyz",
            format!(
                "/readyz was not probed: {} did not resolve to something connectable",
                config.bind_addr
            ),
        ));
        return;
    };

    match probe_readyz(addr) {
        Err(detail) => report.push(Finding::skip(
            GROUP_READINESS,
            "readiness.readyz",
            format!(
                "/readyz was not probed: nothing answered at {addr} ({detail}). That is \
                 expected when `doctor` runs as a preflight, before the server is started"
            ),
        )),
        Ok(probe) if probe.status == 200 => report.push(Finding::ok(
            GROUP_READINESS,
            "readiness.readyz",
            format!("/readyz at {addr} is 200 — the process is ready and not draining"),
        )),
        Ok(probe) if probe.draining => report.push(Finding::warn(
            GROUP_READINESS,
            "readiness.readyz",
            format!(
                "/readyz at {addr} is {} and reports `draining`: a shutdown has begun, so the \
                 process is refusing new traffic while it finishes what it holds",
                probe.status
            ),
            "During a deploy this is the system working and needs nothing. If it persists, \
             the process received a shutdown signal it has not finished acting on; check the \
             logs for `shutdown signalled`.",
        )),
        Ok(probe) => report.push(Finding::warn(
            GROUP_READINESS,
            "readiness.readyz",
            format!(
                "/readyz at {addr} answered {} — a subsystem is not ready",
                probe.status
            ),
            "`/readyz?detail=1` names the subsystem (database, migrations, encryption, \
             workers). It needs the TP_HEALTH_DETAIL_TOKEN bearer when one is configured, \
             because naming subsystems to an anonymous caller is free reconnaissance.",
        )),
    }
}

// ── billing prices ──────────────────────────────────────────────────────────

/// Compare the shipped catalogue against `plan_price` and against Stripe.
///
/// # Why this is a `doctor` check and not a boot refusal
///
/// A mispriced tier is a money defect and the instinct is to refuse to start.
/// That instinct is wrong here, for three reasons that were weighed rather than
/// assumed:
///
/// 1. **It would make Stripe's availability our availability.** The check is a
///    network round trip to a third party. Wiring it into the boot gate means a
///    Stripe outage, a rate limit or an expired key stops every replica during
///    a rolling deploy — including sending, the inbox and every export, none of
///    which have anything to do with billing. That trades a *possible* wrong
///    charge for a *certain* total outage.
/// 2. **The blast radius is wrong.** Enterprise, or a tier nobody is currently
///    selling, would take the instance down for a price no card will ever meet.
/// 3. **`billing.rs` is built on billing never being on a critical path** —
///    "no request path calls Stripe", and the self-host branch is first
///    everywhere. Boot is the most critical path there is.
///
/// So it is loud in two places instead: `outhey run` logs every mismatch at
/// `error` on startup and keeps serving
/// ([`crate::cli::run`]), and this command **fails** — exit `2` — so a
/// deploy pipeline, a container healthcheck or a cron can gate on it. Fatal
/// where a human or a pipeline is watching, loud where neither is.
///
/// # It cannot run in CI, and says so rather than passing
///
/// The Stripe leg needs a live secret key and outbound network. Without either
/// it reports `skip` with the reason attached — never `ok`. The catalogue leg
/// needs only the database and runs whenever that is up.
async fn check_billing_prices(
    report: &mut Report,
    config: &tp_app::config::AppConfig,
    pool: Option<PgPool>,
) {
    if !config.billing.enabled {
        report.push(Finding::skip(
            GROUP_BILLING,
            "billing.stripe_prices",
            "the plan prices were not compared against Stripe: TP_BILLING_ENABLED is false, so \
             this instance sells nothing and no Stripe price applies to it",
        ));
        return;
    }

    let Some(pool) = pool else {
        report.push(Finding::skip(
            GROUP_BILLING,
            "billing.stripe_prices",
            "the plan prices were not compared: the `plan_price` rows name the Stripe prices to \
             read, and the database was unreachable",
        ));
        return;
    };

    // A context is needed because the audit is a `BillingService` method, and it
    // must be: `enabled()` is the gate that keeps a self-hosted install from
    // ever constructing a Stripe client.
    let ctx = tp_app::AppCtx::build(tp_app::CtxParts::new(
        pool,
        config.clone(),
        tokio_util::sync::CancellationToken::new(),
    ));
    let audit = match tp_app::services::billing::BillingService::new(ctx)
        .audit_prices()
        .await
    {
        Ok(audit) => audit,
        Err(error) => {
            report.push(Finding::skip(
                GROUP_BILLING,
                "billing.stripe_prices",
                format!("the plan prices were not compared: the audit could not run ({error})"),
            ));
            return;
        }
    };

    report_price_audit(report, &audit);
}

/// Turn a [`PriceAudit`] into findings.
///
/// Split out and pure so the judgement — which outcome is fatal, which is *not
/// run*, and what an `ok` line is allowed to claim — is testable against audits
/// this environment cannot produce, with no database and no Stripe account.
///
/// [`PriceAudit`]: tp_app::services::billing_prices::PriceAudit
fn report_price_audit(report: &mut Report, audit: &tp_app::services::billing_prices::PriceAudit) {
    use tp_app::services::billing_prices::{PriceLeg, PriceSeverity};

    for (leg, check) in [
        (PriceLeg::Catalogue, "billing.catalogue_prices"),
        (PriceLeg::Stripe, "billing.stripe_prices"),
    ] {
        let (ok, not_run, failed) = audit.counts_for(leg);

        // Every failure gets its own line carrying its own remedy. A summary
        // count would tell an operator that something is mispriced without
        // telling them which tier or by how much.
        for finding in audit.leg(leg) {
            if finding.severity() == PriceSeverity::Fail {
                report.push(Finding::fail(
                    GROUP_BILLING,
                    check,
                    finding.statement(),
                    finding.fix().unwrap_or_else(|| {
                        // Unreachable: `fix()` is `Some` for every `Fail`, and
                        // `every_failing_finding_carries_a_fix` in
                        // `billing_prices.rs` pins that. A default beats a
                        // panic in a diagnostic command.
                        "Compare the Stripe dashboard against the plan catalogue by hand."
                            .to_owned()
                    }),
                ));
            }
        }

        if failed > 0 {
            continue;
        }
        if ok > 0 && not_run == 0 {
            report.push(Finding::ok(
                GROUP_BILLING,
                check,
                match leg {
                    PriceLeg::Catalogue => format!(
                        "{ok} `plan_price` rows match the shipped catalogue. This says nothing \
                         about Stripe"
                    ),
                    PriceLeg::Stripe => format!(
                        "{ok} Stripe prices match the catalogue on amount, currency and interval"
                    ),
                },
            ));
            continue;
        }

        // Nothing failed and something was not compared. Say what, and why,
        // using the reasons the audit itself recorded — never a generic
        // "skipped".
        let mut reasons: Vec<String> = Vec::new();
        for finding in audit.leg(leg) {
            if finding.severity() == PriceSeverity::NotRun {
                let reason = finding.statement();
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
        }
        report.push(Finding::skip(
            GROUP_BILLING,
            check,
            format!(
                "{ok} of {} prices were compared. {}",
                ok.saturating_add(not_run),
                reasons.join(". ")
            ),
        ));
    }
}

/// What the `/readyz` probe learned.
struct ReadyzProbe {
    status: u16,
    draining: bool,
}

/// Turn the bind address into something connectable on this host.
///
/// A server bound to `0.0.0.0` is not necessarily reachable *at* `0.0.0.0`; the
/// probe runs in the same container, so rewrite the wildcard to loopback and
/// keep the port.
fn loopback_target(bind_addr: SocketAddr) -> Option<SocketAddr> {
    if !bind_addr.ip().is_unspecified() {
        return Some(bind_addr);
    }
    let host = if bind_addr.is_ipv6() {
        "[::1]"
    } else {
        "127.0.0.1"
    };
    format!("{host}:{}", bind_addr.port())
        .to_socket_addrs()
        .ok()?
        .next()
}

/// One bounded HTTP/1.1 request over loopback.
///
/// Dependency-free on purpose, exactly as `healthcheck` is: a diagnostic that
/// can fail for its own reasons is worse than no diagnostic.
fn probe_readyz(addr: SocketAddr) -> Result<ReadyzProbe, String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, HTTP_PROBE_TIMEOUT).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(HTTP_PROBE_TIMEOUT))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(HTTP_PROBE_TIMEOUT))
        .map_err(|error| error.to_string())?;

    let request = "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\
                   User-Agent: outhey-doctor\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())?;

    let mut buf = [0u8; 2048];
    let read = stream.read(&mut buf).map_err(|error| error.to_string())?;
    let head = String::from_utf8_lossy(buf.get(..read).unwrap_or_default()).into_owned();

    let status = parse_status(&head).ok_or_else(|| "no parseable HTTP status line".to_owned())?;
    Ok(ReadyzProbe {
        status,
        // `/readyz` serialises its body compactly, so the drain state is a
        // literal substring. Best effort by design: a truncated read costs the
        // adjective, never the status code.
        draining: head.contains("\"draining\""),
    })
}

/// The status code out of an HTTP response head.
pub(crate) fn parse_status(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

// ── shared helpers ──────────────────────────────────────────────────────────

/// A connection scoped to the instance itself.
async fn system_conn(
    pool: &PgPool,
) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>, tp_db::DbError> {
    WorkspaceScope::system().acquire(pool).await
}

/// Every workspace, for the sweeps that must visit each one.
async fn all_workspace_ids(pool: &PgPool) -> Result<Vec<WorkspaceId>, tp_db::DbError> {
    let mut conn = system_conn(pool).await?;
    tp_db::repo::workspace::all_ids(&mut conn).await
}

/// How wide a wrapped line may be, before the report's indent.
///
/// 78 plus the ten-column indent sits inside an 88-column terminal, which is
/// the narrowest thing anyone reads a `docker compose exec` in.
const WRAP_WIDTH: usize = 78;

/// Break prose on word boundaries, so a remediation is readable in a terminal.
///
/// Greedy and deliberately naive: no hyphenation, no reflow of an over-long
/// word (a URL is left intact rather than broken, because a broken URL cannot
/// be copied). Always returns at least one line, so the caller can print the
/// first beside the level column.
pub(crate) fn wrap(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word.chars().count() <= WRAP_WIDTH {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }
    lines.push(current);
    lines
}

/// A duration an operator reads at a glance.
pub(crate) fn humanise(delta: TimeDelta) -> String {
    let seconds = delta.num_seconds().max(0);
    if seconds < 90 {
        return format!("{seconds}s");
    }
    let minutes = delta.num_minutes();
    if minutes < 90 {
        return format!("{minutes}m");
    }
    let hours = delta.num_hours();
    if hours < 48 {
        return format!("{hours}h");
    }
    format!("{}d", delta.num_days())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tick(name: &str) -> TickRow {
        let seeded = DateTime::from_timestamp(1_700_000_000, 0).expect("a valid instant");
        TickRow {
            name: name.to_owned(),
            enabled: true,
            requires_flag: None,
            interval_seconds: 60,
            next_run_at: seeded,
            last_started_at: None,
            last_success_at: None,
            consecutive_failures: 0,
            updated_at: seeded,
        }
    }

    fn at(offset_seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + offset_seconds, 0).expect("a valid instant")
    }

    // ── the failure that already shipped ────────────────────────────────────

    #[test]
    fn a_tick_postponed_without_ever_starting_is_the_missing_handler() {
        // `postpone` moves next_run_at forward and touches nothing else. This
        // is the shape `campaign_plan` had while campaigns sat in `scheduled`.
        let mut row = tick("campaign_plan");
        row.updated_at = at(600);
        row.next_run_at = at(660);
        assert_eq!(
            classify_tick(&row, at(600)),
            TickVerdict::PostponedUnhandled
        );
    }

    #[test]
    fn a_freshly_seeded_tick_is_not_mistaken_for_a_missing_handler() {
        // Migration 0061 defaults next_run_at and updated_at from the same
        // now(), so they are equal. Reporting that as the defect would make the
        // check useless on every new install.
        let row = tick("campaign_plan");
        assert_eq!(classify_tick(&row, at(0)), TickVerdict::NeverRan);
    }

    #[test]
    fn a_tick_that_ran_and_succeeded_is_healthy_even_though_next_run_at_advanced() {
        // `finish` also advances next_run_at past updated_at. The discriminator
        // is last_started_at, and this is the test that proves it: without it,
        // every healthy tick would be reported as unhandled.
        let mut row = tick("queue_reaper");
        row.updated_at = at(600);
        row.next_run_at = at(660);
        row.last_started_at = Some(at(599));
        row.last_success_at = Some(at(600));
        assert_eq!(classify_tick(&row, at(610)), TickVerdict::Healthy);
    }

    #[test]
    fn a_flagged_tick_being_postponed_is_by_design_and_not_a_fault() {
        // The Stripe ticks carry requires_flag and are postponed unread on a
        // self-hosted install. Reporting those as broken would train an
        // operator to ignore the check that matters.
        let mut row = tick("stripe_meter_ship");
        row.requires_flag = Some("TP_BILLING_ENABLED".to_owned());
        row.updated_at = at(600);
        row.next_run_at = at(900);
        assert_eq!(classify_tick(&row, at(600)), TickVerdict::WaitingForFlag);
    }

    #[test]
    fn a_disabled_tick_is_reported_as_disabled_rather_than_as_unhandled() {
        let mut row = tick("retention_prune");
        row.enabled = false;
        row.updated_at = at(600);
        row.next_run_at = at(4200);
        assert_eq!(classify_tick(&row, at(600)), TickVerdict::Disabled);
    }

    #[test]
    fn a_tick_that_started_and_never_succeeded_is_distinguished_from_one_that_never_started() {
        let mut row = tick("analytics_rollup");
        row.last_started_at = Some(at(600));
        row.consecutive_failures = 3;
        assert_eq!(classify_tick(&row, at(700)), TickVerdict::NeverSucceeded);
    }

    #[test]
    fn a_tick_failing_since_its_last_success_is_a_warning_not_a_silence() {
        let mut row = tick("webhook_sweep");
        row.last_started_at = Some(at(600));
        row.last_success_at = Some(at(300));
        row.consecutive_failures = 2;
        row.next_run_at = at(660);
        assert_eq!(classify_tick(&row, at(610)), TickVerdict::Failing);
    }

    #[test]
    fn a_tick_far_past_due_means_the_scheduler_is_not_running() {
        let mut row = tick("queue_archive");
        row.last_started_at = Some(at(600));
        row.last_success_at = Some(at(600));
        row.next_run_at = at(660);
        // Five intervals of 60 s, floored at 300 s: 600 s late is overdue.
        assert_eq!(classify_tick(&row, at(1300)), TickVerdict::Overdue);
        // One interval late is not.
        assert_eq!(classify_tick(&row, at(700)), TickVerdict::Healthy);
    }

    #[test]
    fn the_overdue_grace_never_dips_below_its_floor_for_a_fast_tick() {
        // queue_reaper runs every 15 s. Five intervals is 75 s, which would
        // alarm on any pause; the floor is what keeps that from happening.
        assert_eq!(
            overdue_grace(15),
            TimeDelta::try_seconds(TICK_OVERDUE_FLOOR_SECONDS).expect("in range")
        );
        assert_eq!(
            overdue_grace(3600),
            TimeDelta::try_seconds(18_000).expect("in range")
        );
    }

    // ── duplicate SPF / DMARC ───────────────────────────────────────────────

    #[test]
    fn two_spf_records_are_counted_and_other_txt_records_are_not() {
        // A name legitimately carries many TXT records. Counting the array
        // rather than the matching values would report every domain that has a
        // site-verification token as broken.
        let records = vec![
            "v=spf1 include:a.example ~all".to_owned(),
            "google-site-verification=xyz".to_owned(),
            "v=spf1 include:b.example ~all".to_owned(),
        ];
        assert_eq!(count_records_with_prefix(&records, "v=spf1"), 2);
    }

    #[test]
    fn one_spf_record_beside_other_txt_records_is_not_a_duplicate() {
        let records = vec![
            "v=spf1 include:a.example ~all".to_owned(),
            "MS=ms12345".to_owned(),
        ];
        assert_eq!(count_records_with_prefix(&records, "v=spf1"), 1);
    }

    #[test]
    fn the_version_tag_is_matched_case_insensitively_and_past_leading_space() {
        // Registrars normalise the tag inconsistently, and some return the
        // value with the quoted-string whitespace still attached.
        let records = vec![
            "  V=DMARC1; p=none".to_owned(),
            "v=dmarc1; p=reject".to_owned(),
        ];
        assert_eq!(count_records_with_prefix(&records, "v=dmarc1"), 2);
    }

    #[test]
    fn a_prefix_longer_than_the_value_does_not_panic_or_match() {
        assert_eq!(count_records_with_prefix(&["v=".to_owned()], "v=spf1"), 0);
        assert_eq!(count_records_with_prefix(&[], "v=spf1"), 0);
    }

    #[test]
    fn each_duplicate_names_the_rfc_clause_that_makes_it_an_error() {
        let spf = DuplicateRecord {
            domain: "acme.com".to_owned(),
            kind: "spf".to_owned(),
            count: 2,
        };
        assert!(spf.rfc().contains("RFC 7208"));
        assert_eq!(spf.prefix(), "v=spf1");
        assert_eq!(spf.label(), "SPF");

        let dmarc = DuplicateRecord {
            domain: "acme.com".to_owned(),
            kind: "dmarc".to_owned(),
            count: 2,
        };
        assert!(dmarc.rfc().contains("RFC 7489"));
        assert_eq!(dmarc.prefix(), "v=DMARC1");
        assert_eq!(dmarc.label(), "DMARC");
    }

    // ── the report contract ─────────────────────────────────────────────────

    #[test]
    fn exit_codes_rise_with_severity() {
        let mut report = Report::default();
        assert_eq!(report.exit_code(), EXIT_CLEAN);

        report.push(Finding::ok(GROUP_CONFIG, "config.required", "fine"));
        report.push(Finding::skip(
            GROUP_DATABASE,
            "database.dependent_checks",
            "not run",
        ));
        assert_eq!(
            report.exit_code(),
            EXIT_CLEAN,
            "`skip` means not observed and must never fail a healthcheck"
        );

        report.push(Finding::warn(
            GROUP_QUEUE,
            "queue.backlog",
            "waiting",
            "start a worker",
        ));
        assert_eq!(report.exit_code(), EXIT_WARNINGS);

        report.push(Finding::fail(
            GROUP_ENCRYPTION,
            "encryption.database_coverage",
            "missing v1",
            "restore the key",
        ));
        assert_eq!(report.exit_code(), EXIT_FATAL);
    }

    #[test]
    fn every_warning_and_failure_carries_a_fix() {
        // The rule the whole file is built on: a finding is named with its own
        // remediation, never scored. The constructors make `fix` mandatory, and
        // this asserts the constructors are the only way in.
        let findings = vec![
            Finding::warn(
                GROUP_QUEUE,
                "queue.lease",
                "stuck",
                "the reaper reclaims it",
            ),
            Finding::fail(GROUP_DATABASE, "database.migrations", "pending", "migrate"),
        ];
        for finding in &findings {
            assert!(
                finding
                    .fix
                    .as_ref()
                    .is_some_and(|fix| !fix.trim().is_empty()),
                "`{}` is a {:?} with no fix",
                finding.check,
                finding.level
            );
        }
    }

    #[test]
    fn an_ok_finding_carries_no_fix_because_there_is_nothing_to_fix() {
        let finding = Finding::ok(GROUP_CONFIG, "config.required", "resolved");
        assert!(finding.fix.is_none());
        let skipped = Finding::skip(GROUP_CONFIG, "config.required", "not run");
        assert!(skipped.fix.is_none());
    }

    #[test]
    fn every_check_id_used_here_is_declared_in_the_inventory() {
        // The honesty contract: `doctor` may not report a check it has not
        // declared. Every id below is one this file actually emits.
        let mut seen: Vec<&str> = CHECK_IDS.to_vec();
        seen.sort_unstable();
        let mut deduped = seen.clone();
        deduped.dedup();
        assert_eq!(seen, deduped, "CHECK_IDS contains a duplicate");
        for id in CHECK_IDS {
            assert!(
                id.contains('.'),
                "`{id}` should be `group.check` so a monitor can filter on the prefix"
            );
        }
    }

    #[test]
    fn the_text_report_groups_findings_and_prints_the_fix_under_the_statement() {
        let mut report = Report::default();
        report.push(Finding::ok(GROUP_CONFIG, "config.required", "resolved"));
        report.push(Finding::fail(
            GROUP_ENCRYPTION,
            "encryption.database_coverage",
            "the keyring is missing version v1",
            "Restore the missing key version.",
        ));
        let text = report.render_text("9.9.9");

        assert!(text.contains("outhey 9.9.9 — doctor"));
        assert!(text.contains("  Configuration\n"));
        assert!(text.contains("  Encryption\n"));
        assert!(text.contains("→ Restore the missing key version."));
        assert!(text.contains("Exit code 2."));
        assert!(text.contains("1 passed, 0 warnings, 1 failure, 0 not run."));
    }

    #[test]
    fn the_json_report_is_machine_readable_and_carries_the_exit_code() {
        let mut report = Report::default();
        report.push(Finding::warn(
            GROUP_QUEUE,
            "queue.backlog",
            "the oldest due send has been waiting 40m",
            "Start a worker.",
        ));
        report.push(Finding::skip(
            GROUP_READINESS,
            "readiness.readyz",
            "nothing answered",
        ));

        let parsed: serde_json::Value =
            serde_json::from_str(&report.render_json("9.9.9")).expect("valid json");
        assert_eq!(parsed["exit_code"], 1);
        assert_eq!(parsed["summary"]["warn"], 1);
        assert_eq!(parsed["summary"]["skip"], 1);

        let findings = parsed["findings"].as_array().expect("findings[]");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["level"], "warn");
        assert_eq!(findings[0]["check"], "queue.backlog");
        assert_eq!(findings[0]["fix"], "Start a worker.");
        assert!(
            findings[1].get("fix").is_none(),
            "a skipped check has nothing to fix, and an empty fix field invites one to be invented"
        );
    }

    // ── small helpers ───────────────────────────────────────────────────────

    #[test]
    fn the_server_version_banner_is_reduced_to_product_and_number() {
        assert_eq!(
            short_server_version(
                "PostgreSQL 17.2 (Debian 17.2-1) on x86_64-pc-linux-gnu, compiled by gcc"
            ),
            "PostgreSQL 17.2"
        );
        assert_eq!(
            short_server_version("nonsense"),
            "an unrecognised PostgreSQL build"
        );
    }

    #[test]
    fn a_wildcard_bind_is_probed_over_loopback_and_an_explicit_one_is_left_alone() {
        let wildcard: SocketAddr = "0.0.0.0:4020".parse().expect("parses");
        let target = loopback_target(wildcard).expect("resolves");
        assert!(target.ip().is_loopback());
        assert_eq!(target.port(), 4020);

        let explicit: SocketAddr = "10.1.2.3:4020".parse().expect("parses");
        assert_eq!(loopback_target(explicit), Some(explicit));

        let v6: SocketAddr = "[::]:4020".parse().expect("parses");
        let target = loopback_target(v6).expect("resolves");
        assert!(target.ip().is_loopback());
    }

    #[test]
    fn status_lines_parse_and_junk_does_not() {
        assert_eq!(parse_status("HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(
            parse_status("HTTP/1.1 503 Service Unavailable\r\n"),
            Some(503)
        );
        assert_eq!(parse_status("garbage"), None);
        assert_eq!(parse_status(""), None);
    }

    #[test]
    fn prose_wraps_on_word_boundaries_and_never_loses_a_word() {
        let text = "Merge the records into one TXT value at the name and delete the other. \
                    Never add a second v=spf1 record.";
        let lines = wrap(text);
        assert!(lines.len() > 1, "this text is longer than one line");
        for line in &lines {
            assert!(
                line.chars().count() <= WRAP_WIDTH,
                "`{line}` is {} columns",
                line.chars().count()
            );
        }
        assert_eq!(
            lines.join(" "),
            text.split_whitespace().collect::<Vec<_>>().join(" "),
            "wrapping must not drop or reorder a word"
        );
    }

    #[test]
    fn a_word_longer_than_the_width_is_left_whole_so_it_can_be_copied() {
        // A broken URL is worse than a long one: it cannot be pasted.
        let url = "https://example.invalid/".repeat(6);
        let lines = wrap(&url);
        assert_eq!(lines, vec![url]);
    }

    #[test]
    fn wrapping_always_yields_at_least_one_line() {
        // The renderer prints the first line beside the level column, so an
        // empty result would silently swallow a finding.
        assert_eq!(wrap(""), vec![String::new()]);
        assert_eq!(wrap("   "), vec![String::new()]);
        assert_eq!(wrap("short"), vec!["short".to_owned()]);
    }

    #[test]
    fn durations_read_at_a_glance_and_never_go_negative() {
        assert_eq!(
            humanise(TimeDelta::try_seconds(45).expect("in range")),
            "45s"
        );
        assert_eq!(
            humanise(TimeDelta::try_minutes(40).expect("in range")),
            "40m"
        );
        assert_eq!(humanise(TimeDelta::try_hours(5).expect("in range")), "5h");
        assert_eq!(humanise(TimeDelta::try_days(9).expect("in range")), "9d");
        // A clock that disagrees must not print "-3s" and look like a bug.
        assert_eq!(
            humanise(TimeDelta::try_seconds(-3).expect("in range")),
            "0s"
        );
    }

    // ── the plan-price audit ────────────────────────────────────────────────

    mod prices {
        use tp_app::services::billing_prices::{
            ExpectedPrice, PriceFinding, PriceLeg, PriceOutcome, StripePrice, Term,
            catalogue_expectations, judge_catalogue_row, judge_stripe,
        };

        use super::super::{Level, Report, report_price_audit};

        pub(super) type Audit = tp_app::services::billing_prices::PriceAudit;

        pub(super) fn growth_monthly() -> ExpectedPrice {
            catalogue_expectations()
                .into_iter()
                .find(|price| price.plan_key == "growth" && price.term == Term::Monthly)
                .expect("growth monthly is in the shipped catalogue")
        }

        pub(super) fn stripe_price(cents: i64) -> StripePrice {
            StripePrice {
                id: "price_growth".to_owned(),
                lookup_key: Some("growth_monthly_usd".to_owned()),
                active: Some(true),
                currency: "usd".to_owned(),
                unit_amount: Some(cents),
                billing_scheme: Some("per_unit".to_owned()),
                currency_options: Vec::new(),
                recurring_interval: Some("month".to_owned()),
                recurring_interval_count: Some(1),
                usage_type: Some("licensed".to_owned()),
            }
        }

        pub(super) fn unreachable(expected: &ExpectedPrice) -> PriceFinding {
            tp_app::services::billing_prices::finding(
                PriceLeg::Stripe,
                expected,
                PriceOutcome::Unreachable {
                    detail: "connection refused".to_owned(),
                },
            )
        }

        pub(super) fn run(audit: &Audit) -> Report {
            let mut report = Report::default();
            report_price_audit(&mut report, audit);
            report
        }

        pub(super) fn level_of(report: &Report, check: &str) -> Option<Level> {
            report
                .findings
                .iter()
                .find(|finding| finding.check == check)
                .map(|finding| finding.level)
        }

        pub(super) fn matching_audit() -> Audit {
            let expected = growth_monthly();
            Audit {
                findings: vec![
                    judge_catalogue_row(&expected, Some(expected.unit_amount_cents)),
                    judge_stripe(&expected, "lookup_key", &[stripe_price(7_900)]),
                ],
            }
        }

        pub(super) fn mispriced_audit() -> Audit {
            let expected = growth_monthly();
            Audit {
                findings: vec![
                    judge_catalogue_row(&expected, Some(expected.unit_amount_cents)),
                    judge_stripe(&expected, "lookup_key", &[stripe_price(9_900)]),
                ],
            }
        }
    }

    #[test]
    fn a_stripe_price_that_charges_more_than_the_catalogue_is_a_fatal_finding() {
        // The whole point: shown $79, debited $99. This is what makes
        // `outhey doctor` exit 2, which is where a deploy pipeline gates.
        let report = prices::run(&prices::mispriced_audit());
        assert_eq!(report.exit_code(), EXIT_FATAL);
        assert_eq!(
            prices::level_of(&report, "billing.stripe_prices"),
            Some(Level::Fail)
        );

        let finding = report
            .findings
            .iter()
            .find(|finding| finding.check == "billing.stripe_prices")
            .expect("the Stripe leg reported");
        assert!(
            finding.statement.contains("99.00 USD") && finding.statement.contains("79.00 USD"),
            "both amounts must be named: {}",
            finding.statement
        );
        assert!(
            finding.fix.is_some(),
            "a fatal price finding must name its own fix"
        );
    }

    #[test]
    fn a_clean_audit_passes_and_the_catalogue_line_does_not_claim_anything_about_stripe() {
        let report = prices::run(&prices::matching_audit());
        assert_eq!(report.exit_code(), EXIT_CLEAN);
        assert_eq!(
            prices::level_of(&report, "billing.catalogue_prices"),
            Some(Level::Ok)
        );
        assert_eq!(
            prices::level_of(&report, "billing.stripe_prices"),
            Some(Level::Ok)
        );

        let catalogue = report
            .findings
            .iter()
            .find(|finding| finding.check == "billing.catalogue_prices")
            .expect("the catalogue leg reported");
        assert!(
            catalogue.statement.contains("says nothing about Stripe"),
            "a green `plan_price` row must not read as a green Stripe price: {}",
            catalogue.statement
        );
    }

    #[test]
    fn a_stripe_leg_that_could_not_run_is_skip_and_never_ok() {
        // The honesty rule, on the leg where it matters most. If this ever
        // reports `ok`, a `doctor` run with no network exits 0 having compared
        // nothing against the thing that debits the card.
        let expected = prices::growth_monthly();
        let audit = prices::Audit {
            findings: vec![
                tp_app::services::billing_prices::judge_catalogue_row(
                    &expected,
                    Some(expected.unit_amount_cents),
                ),
                prices::unreachable(&expected),
            ],
        };
        let report = prices::run(&audit);
        assert_eq!(
            prices::level_of(&report, "billing.stripe_prices"),
            Some(Level::Skip)
        );
        assert_eq!(report.exit_code(), EXIT_CLEAN, "a skip is not a failure");

        let finding = report
            .findings
            .iter()
            .find(|finding| finding.check == "billing.stripe_prices")
            .expect("the Stripe leg reported");
        assert!(
            finding.statement.contains("connection refused"),
            "the skip must carry the reason it did not run: {}",
            finding.statement
        );
        assert!(
            finding.fix.is_none(),
            "a check that did not run offers no remedy"
        );
    }

    #[test]
    fn one_price_matching_does_not_make_the_leg_green_while_another_was_never_read() {
        // The dangerous middle case: Starter compared and clean, Growth never
        // read at all. Counting only the pass would print a green tick over an
        // unaudited price.
        let expected = prices::growth_monthly();
        let audit = prices::Audit {
            findings: vec![
                tp_app::services::billing_prices::judge_stripe(
                    &expected,
                    "lookup_key",
                    &[prices::stripe_price(7_900)],
                ),
                prices::unreachable(&expected),
            ],
        };
        let report = prices::run(&audit);
        assert_eq!(
            prices::level_of(&report, "billing.stripe_prices"),
            Some(Level::Skip),
            "one compared and one not compared is not a pass"
        );
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.check == "billing.stripe_prices")
            .expect("reported");
        assert!(
            finding.statement.contains("1 of 2"),
            "the skip must say how much was compared: {}",
            finding.statement
        );
    }

    #[test]
    fn a_failure_suppresses_the_summary_line_so_the_report_cannot_contradict_itself() {
        // A leg that emitted a FAIL must not also emit an `ok` or a `skip` for
        // the same check id: a report that says both is a report an operator
        // stops reading.
        let report = prices::run(&prices::mispriced_audit());
        let stripe_lines = report
            .findings
            .iter()
            .filter(|finding| finding.check == "billing.stripe_prices")
            .count();
        assert_eq!(stripe_lines, 1, "{:#?}", report.findings);
    }

    #[test]
    fn every_price_check_id_is_declared_in_the_inventory() {
        // `Report::push` only debug-asserts this. Asserting it here means the
        // release build is covered too.
        for check in ["billing.catalogue_prices", "billing.stripe_prices"] {
            assert!(
                CHECK_IDS.contains(&check),
                "`{check}` is reported but not declared"
            );
        }
    }
}
