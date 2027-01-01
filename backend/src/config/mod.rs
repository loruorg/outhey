//! Configuration: precedence, provenance, validation, redaction.
//!
//! # Precedence, lowest to highest
//!
//! **built-in defaults → optional TOML file → environment → CLI flags.**
//!
//! The TOML overlay is off the happy path on purpose. `PRODUCT.md` sets the bar
//! at "one documented `.env`", so environment variables are the primary surface
//! and every setting has one. The file exists for operators who want structured
//! config under `/etc/outhey/config.toml`, or who want to express a per-provider
//! limit table without forty environment variables.
//!
//! # Why provenance is tracked
//!
//! `outhey config` prints where each value came from. That single column is
//! what turns "the limit is 50 and I set it to 200" from a support thread into
//! a five-second answer — the value came from the file, and the environment
//! variable the operator edited never applied. clap already knows
//! (`ArgMatches::value_source`), so the answer costs nothing to keep.
//!
//! # Redaction
//!
//! Secrets print as `<redacted: sha256:abcd1234>` — the first eight hex of the
//! SHA-256. Two environments can be compared without either being revealed,
//! which is the actual thing an operator needs from a secret in a config dump.

pub(crate) mod args;
pub(crate) mod keys;
mod relay;

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::ArgMatches;
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use tp_app::config::{
    AppConfig, BillingConfig, EgressConfig, FeatureConfig, HttpConfig, LlmConfig, LogFormat,
    MailConfig, OAuthConfig, ObservabilityConfig, OidcConfig, RateLimitConfig, RunMode,
    SecurityConfig, StorageConfig, TrustedProxy, WorkerConfig,
};

pub(crate) use args::ConfigArgs;

/// Where a value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// The built-in default.
    Default,
    /// The optional TOML file.
    File,
    /// An environment variable.
    Env,
    /// A command-line flag.
    Flag,
}

impl Source {
    /// The label printed by `outhey config`.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::File => "file",
            Self::Env => "env",
            Self::Flag => "flag",
        }
    }
}

/// One resolved setting, ready to print.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// Dotted path, e.g. `database.max_connections`.
    pub(crate) key: String,
    /// The environment variable that sets it.
    pub(crate) env: Option<String>,
    /// The value, already redacted if it is a secret.
    pub(crate) value: String,
    /// Where it came from.
    pub(crate) source: Source,
    /// Whether the printed value is a redaction.
    pub(crate) secret: bool,
}

/// The resolved configuration plus everything needed to explain it.
#[derive(Debug)]
pub(crate) struct Effective {
    /// What the process will run with.
    pub(crate) config: AppConfig,
    /// Every setting, in printing order.
    pub(crate) entries: Vec<Entry>,
    /// Non-fatal findings: a misspelled `TP_*` variable, a risky combination.
    pub(crate) warnings: Vec<String>,
    /// The TOML file that was read, if any.
    pub(crate) config_file: Option<PathBuf>,
}

/// Output shape for `outhey config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Format {
    /// Aligned columns with a provenance annotation. The default.
    Table,
    /// A TOML document that can be used as the config file.
    Toml,
    /// Machine-readable.
    Json,
    /// `NAME=value` lines, in `.env` shape.
    Env,
}

impl Effective {
    /// Render for `outhey config`.
    #[must_use]
    pub(crate) fn render(&self, format: Format) -> String {
        match format {
            Format::Table => self.render_table(),
            Format::Toml => self.render_toml(),
            Format::Json => self.render_json(),
            Format::Env => self.render_env(),
        }
    }

    fn render_table(&self) -> String {
        let width = self
            .entries
            .iter()
            .map(|entry| entry.key.len())
            .max()
            .unwrap_or(0);
        let value_width = self
            .entries
            .iter()
            .map(|entry| entry.value.len())
            .max()
            .unwrap_or(0)
            .min(48);

        let mut out = String::new();
        for entry in &self.entries {
            let annotation = match (&entry.env, entry.source) {
                (Some(env), Source::Env) => format!("[env {env}]"),
                (_, Source::Flag) => format!("[flag --{}]", entry.key.replace('.', "-")),
                (_, Source::File) => match &self.config_file {
                    Some(path) => format!("[file {}]", path.display()),
                    None => "[file]".to_owned(),
                },
                _ => "[default]".to_owned(),
            };
            let _ = writeln!(
                out,
                "{:<width$}  {:<value_width$}  {annotation}",
                entry.key, entry.value
            );
        }
        out
    }

    fn render_env(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            if let Some(env) = &entry.env {
                let _ = writeln!(out, "{env}={}", entry.value);
            }
        }
        out
    }

    fn render_json(&self) -> String {
        let items: Vec<serde_json::Value> = self
            .entries
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "key": entry.key,
                    "env": entry.env,
                    "value": entry.value,
                    "source": entry.source.label(),
                    "secret": entry.secret,
                })
            })
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({
            "config_file": self.config_file.as_ref().map(|p| p.display().to_string()),
            "settings": items,
            "warnings": self.warnings,
        }))
        .unwrap_or_else(|_| "{}".to_owned())
    }

    fn render_toml(&self) -> String {
        let mut sections: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
        for entry in &self.entries {
            let section = entry.key.split_once('.').map_or("", |(head, _)| head);
            sections.entry(section).or_default().push(entry);
        }

        let mut out = String::from(
            "# Effective configuration, with every secret redacted.\n\
             # Redactions are `sha256:<first 8 hex>` so two environments can be compared\n\
             # without either being revealed. Replace them with real values before use.\n",
        );
        for (section, entries) in sections {
            if !section.is_empty() {
                let _ = writeln!(out, "\n[{section}]");
            }
            for entry in entries {
                let leaf = entry
                    .key
                    .rsplit_once('.')
                    .map_or(entry.key.as_str(), |(_, t)| t);
                let _ = writeln!(out, "{leaf} = {}", toml_scalar(&entry.value));
            }
        }
        out
    }
}

/// Quote a rendered value for TOML, leaving unambiguous scalars bare.
fn toml_scalar(value: &str) -> String {
    if value == "true" || value == "false" {
        return value.to_owned();
    }
    if value.parse::<i64>().is_ok() || value.parse::<f64>().is_ok() {
        return value.to_owned();
    }
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The redaction shown in place of a secret.
#[must_use]
pub(crate) fn redact(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    let hex = digest.iter().take(4).fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    });
    format!("<redacted: sha256:{hex}>")
}

/// Reads TOML values by dotted path.
#[derive(Debug, Default)]
struct Overlay {
    table: Option<toml::Table>,
}

impl Overlay {
    fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading the config file {}", path.display()))?;
        let table: toml::Table = text
            .parse()
            .with_context(|| format!("parsing {} as TOML", path.display()))?;
        Ok(Self { table: Some(table) })
    }

    /// The value at `a.b.c`, rendered as a scalar string.
    fn get(&self, path: &str) -> Option<String> {
        let mut current = self.table.as_ref()?.get(path.split('.').next()?)?;
        for segment in path.split('.').skip(1) {
            current = current.as_table()?.get(segment)?;
        }
        match current {
            toml::Value::String(text) => Some(text.clone()),
            toml::Value::Integer(value) => Some(value.to_string()),
            toml::Value::Float(value) => Some(value.to_string()),
            toml::Value::Boolean(value) => Some(value.to_string()),
            toml::Value::Array(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .filter_map(|item| match item {
                        toml::Value::String(text) => Some(text.clone()),
                        toml::Value::Integer(value) => Some(value.to_string()),
                        _ => None,
                    })
                    .collect();
                Some(parts.join(","))
            }
            _ => None,
        }
    }
}

/// Resolves one setting at a time, recording where it came from.
struct Resolver<'a> {
    matches: &'a ArgMatches,
    envs: &'a BTreeMap<String, String>,
    overlay: &'a Overlay,
    entries: Vec<Entry>,
}

impl Resolver<'_> {
    fn source_of(&self, id: &str) -> Source {
        match self.matches.value_source(id) {
            Some(clap::parser::ValueSource::CommandLine) => Source::Flag,
            Some(clap::parser::ValueSource::EnvVariable) => Source::Env,
            _ => Source::Default,
        }
    }

    fn record(&mut self, key: &str, id: &str, value: String, source: Source, secret: bool) {
        self.entries.push(Entry {
            key: key.to_owned(),
            env: self.envs.get(id).cloned(),
            value,
            source,
            secret,
        });
    }

    /// A value clap always has, possibly overridden by the file.
    fn scalar<T>(&mut self, key: &str, id: &str, from_clap: T) -> Result<T>
    where
        T: std::str::FromStr + fmt::Display,
        T::Err: fmt::Display,
    {
        let mut source = self.source_of(id);
        let mut value = from_clap;
        if source == Source::Default
            && let Some(text) = self.overlay.get(key)
        {
            value = text
                .parse::<T>()
                .map_err(|error| anyhow!("the config file's `{key}` is not valid: {error}"))?;
            source = Source::File;
        }
        self.record(key, id, value.to_string(), source, false);
        Ok(value)
    }

    /// A value that may be absent entirely.
    fn optional<T>(&mut self, key: &str, id: &str, from_clap: Option<T>) -> Result<Option<T>>
    where
        T: std::str::FromStr + fmt::Display,
        T::Err: fmt::Display,
    {
        let mut source = self.source_of(id);
        let mut value = from_clap;
        if value.is_none()
            && let Some(text) = self.overlay.get(key)
        {
            value = Some(
                text.parse::<T>()
                    .map_err(|error| anyhow!("the config file's `{key}` is not valid: {error}"))?,
            );
            source = Source::File;
        }
        let rendered = value
            .as_ref()
            .map_or_else(|| "(unset)".to_owned(), ToString::to_string);
        self.record(key, id, rendered, source, false);
        Ok(value)
    }

    /// A secret, recorded as its redaction.
    fn secret(
        &mut self,
        key: &str,
        id: &str,
        from_clap: Option<SecretString>,
    ) -> Option<SecretString> {
        let mut source = self.source_of(id);
        let mut value = from_clap;
        if value.is_none()
            && let Some(text) = self.overlay.get(key)
        {
            value = Some(SecretString::from(text));
            source = Source::File;
        }
        let rendered = value
            .as_ref()
            .map_or_else(|| "(unset)".to_owned(), |s| redact(s.expose_secret()));
        self.record(key, id, rendered, source, true);
        value
    }

    /// A comma-separated list.
    fn list(&mut self, key: &str, id: &str, from_clap: Vec<String>) -> Vec<String> {
        let mut source = self.source_of(id);
        let mut value = from_clap;
        if source == Source::Default
            && let Some(text) = self.overlay.get(key)
        {
            value = text
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect();
            source = Source::File;
        }
        let rendered = if value.is_empty() {
            "(empty)".to_owned()
        } else {
            value.join(",")
        };
        self.record(key, id, rendered, source, false);
        value
    }
}

/// Build the environment-variable map from the clap command, so env names come
/// from the same place as everything else.
fn env_names(command: &clap::Command) -> BTreeMap<String, String> {
    command
        .get_arguments()
        .filter_map(|arg| {
            let env = arg.get_env()?.to_str()?;
            Some((arg.get_id().to_string(), env.to_owned()))
        })
        .collect()
}

/// Resolve everything.
///
/// `require_secrets` is false for `outhey config`, which must print a
/// configuration on a host where the key has not been generated yet — that is
/// exactly when an operator needs it — and true for anything that will open the
/// database.
#[expect(
    clippy::too_many_lines,
    reason = "one statement per setting; a split would only hide the list"
)]
pub(crate) fn load(
    args: &ConfigArgs,
    matches: &ArgMatches,
    command: &clap::Command,
    config_file: Option<&Path>,
    require_secrets: bool,
) -> Result<Effective> {
    let overlay = Overlay::load(config_file)?;
    let envs = env_names(command);
    let mut warnings = unknown_env_warnings(&envs);

    let mut r = Resolver {
        matches,
        envs: &envs,
        overlay: &overlay,
        entries: Vec::new(),
    };

    // ── core ────────────────────────────────────────────────────────────────
    let public_url_text =
        r.optional::<String>("public_url", "public_url", args.public_url.clone())?;
    let bind_addr = r.scalar("bind_addr", "bind_addr", args.bind_addr)?;
    let data_dir = r.scalar("data_dir", "data_dir", args.data_dir.display().to_string())?;
    let data_dir = PathBuf::from(data_dir);
    let mode_text = r.scalar("mode", "mode", args.mode.clone())?;
    let trusted_proxy_text = r.list(
        "trusted_proxies",
        "trusted_proxies",
        args.trusted_proxies.clone(),
    );
    let shutdown_timeout = r.scalar(
        "shutdown_timeout",
        "shutdown_timeout",
        HumanDuration(args.shutdown_timeout),
    )?;
    let allow_insecure_public_url = r.scalar(
        "allow_insecure_public_url",
        "allow_insecure_public_url",
        args.allow_insecure_public_url,
    )?;
    let allow_generated_key = r.scalar(
        "allow_generated_key",
        "allow_generated_key",
        args.allow_generated_key,
    )?;
    let encryption_key = r.secret(
        "encryption_key",
        "encryption_key",
        args.encryption_key.clone(),
    );

    // ── database ────────────────────────────────────────────────────────────
    let database_url = r.secret("database.url", "database_url", args.database_url.clone());
    let database_migration_url = r.secret(
        "database.migration_url",
        "database_migration_url",
        args.database_migration_url.clone(),
    );
    let database_max_connections = r.optional::<u32>(
        "database.max_connections",
        "database_max_connections",
        args.database_max_connections,
    )?;
    let database_min_connections = r.scalar(
        "database.min_connections",
        "database_min_connections",
        args.database_min_connections,
    )?;
    let database_acquire_timeout = r.scalar(
        "database.acquire_timeout",
        "database_acquire_timeout",
        HumanDuration(args.database_acquire_timeout),
    )?;
    let database_statement_timeout = r.scalar(
        "database.statement_timeout",
        "database_statement_timeout",
        HumanDuration(args.database_statement_timeout),
    )?;
    let database_statement_cache = r.scalar(
        "database.statement_cache",
        "database_statement_cache",
        args.database_statement_cache,
    )?;
    let db_connect_timeout = r.scalar(
        "database.connect_timeout",
        "db_connect_timeout",
        HumanDuration(args.db_connect_timeout),
    )?;
    let db_ssl_root_cert = r.optional::<String>(
        "database.ssl_root_cert",
        "db_ssl_root_cert",
        args.db_ssl_root_cert
            .as_ref()
            .map(|p| p.display().to_string()),
    )?;
    let auto_migrate = r.scalar("database.auto_migrate", "auto_migrate", args.auto_migrate)?;

    // ── workers ─────────────────────────────────────────────────────────────
    let worker_concurrency = r.scalar(
        "worker.concurrency",
        "worker_concurrency",
        args.worker_concurrency,
    )?;
    let worker_poll_interval = r.scalar(
        "worker.poll_interval",
        "worker_poll_interval",
        HumanDuration(args.worker_poll_interval),
    )?;
    let job_lease_duration = r.scalar(
        "worker.lease_duration",
        "job_lease_duration",
        HumanDuration(args.job_lease_duration),
    )?;
    let job_max_attempts = r.scalar(
        "worker.max_attempts",
        "job_max_attempts",
        args.job_max_attempts,
    )?;
    let scheduler_enabled = r.scalar(
        "worker.scheduler_enabled",
        "scheduler_enabled",
        args.scheduler_enabled,
    )?;
    let imap_idle_enabled = r.scalar(
        "worker.imap_idle_enabled",
        "imap_idle_enabled",
        args.imap_idle_enabled,
    )?;
    let imap_idle_max_connections = r.scalar(
        "worker.imap_idle_max_connections",
        "imap_idle_max_connections",
        args.imap_idle_max_connections,
    )?;
    let imap_poll_interval = r.scalar(
        "worker.imap_poll_interval",
        "imap_poll_interval",
        HumanDuration(args.imap_poll_interval),
    )?;
    let smtp_connect_timeout = r.scalar(
        "worker.smtp_connect_timeout",
        "smtp_connect_timeout",
        HumanDuration(args.smtp_connect_timeout),
    )?;
    let smtp_command_timeout = r.scalar(
        "worker.smtp_command_timeout",
        "smtp_command_timeout",
        HumanDuration(args.smtp_command_timeout),
    )?;

    // ── security ────────────────────────────────────────────────────────────
    let disable_registration = r.scalar(
        "security.disable_registration",
        "disable_registration",
        args.disable_registration,
    )?;
    let allow_password_login = r.scalar(
        "security.allow_password_login",
        "allow_password_login",
        args.allow_password_login,
    )?;
    let require_email_verification = r.scalar(
        "security.require_email_verification",
        "require_email_verification",
        args.require_email_verification,
    )?;
    let password_min_length = r.scalar(
        "security.password_min_length",
        "password_min_length",
        args.password_min_length,
    )?;
    let password_breach_check = r.scalar(
        "security.password_breach_check",
        "password_breach_check",
        args.password_breach_check,
    )?;
    let session_idle_timeout = r.scalar(
        "security.session_idle_timeout",
        "session_idle_timeout",
        HumanDuration(args.session_idle_timeout),
    )?;
    let session_absolute_timeout = r.scalar(
        "security.session_absolute_timeout",
        "session_absolute_timeout",
        HumanDuration(args.session_absolute_timeout),
    )?;
    let session_max_per_user = r.scalar(
        "security.session_max_per_user",
        "session_max_per_user",
        args.session_max_per_user,
    )?;
    let enforce_2fa = r.scalar("security.enforce_2fa", "enforce_2fa", args.enforce_2fa)?;
    let login_max_attempts = r.scalar(
        "security.login_max_attempts",
        "login_max_attempts",
        args.login_max_attempts,
    )?;
    let login_attempt_window = r.scalar(
        "security.login_attempt_window",
        "login_attempt_window",
        HumanDuration(args.login_attempt_window),
    )?;
    let login_lockout_duration = r.scalar(
        "security.login_lockout_duration",
        "login_lockout_duration",
        HumanDuration(args.login_lockout_duration),
    )?;
    let bootstrap_token = r.secret(
        "security.bootstrap_token",
        "bootstrap_token",
        args.bootstrap_token.clone(),
    );
    let internal_token = r.secret(
        "security.internal_token",
        "internal_token",
        args.internal_token.clone(),
    );

    // ── single sign-on ──────────────────────────────────────────────────────
    let oidc_issuer_url = r.optional::<String>(
        "oidc.issuer_url",
        "oidc_issuer_url",
        args.oidc_issuer_url.clone(),
    )?;
    let oidc_client_id = r.optional::<String>(
        "oidc.client_id",
        "oidc_client_id",
        args.oidc_client_id.clone(),
    )?;
    let oidc_client_secret = r.secret(
        "oidc.client_secret",
        "oidc_client_secret",
        args.oidc_client_secret.clone(),
    );
    let oidc_scopes = r.scalar("oidc.scopes", "oidc_scopes", args.oidc_scopes.clone())?;
    let oidc_display_name = r.scalar(
        "oidc.display_name",
        "oidc_display_name",
        args.oidc_display_name.clone(),
    )?;
    let oidc_auto_provision = r.scalar(
        "oidc.auto_provision",
        "oidc_auto_provision",
        args.oidc_auto_provision,
    )?;
    let oidc_allowed_email_domains = r.list(
        "oidc.allowed_email_domains",
        "oidc_allowed_email_domains",
        args.oidc_allowed_email_domains.clone(),
    );
    let oidc_admin_groups = r.list(
        "oidc.admin_groups",
        "oidc_admin_groups",
        args.oidc_admin_groups.clone(),
    );
    let oidc_redirect_path = r.scalar(
        "oidc.redirect_path",
        "oidc_redirect_path",
        args.oidc_redirect_path.clone(),
    )?;

    // ── mailbox provider OAuth ──────────────────────────────────────────────
    let google_client_id = r.optional::<String>(
        "oauth.google_client_id",
        "google_client_id",
        args.google_client_id.clone(),
    )?;
    let google_client_secret = r.secret(
        "oauth.google_client_secret",
        "google_client_secret",
        args.google_client_secret.clone(),
    );
    let google_login_enabled = r.scalar(
        "oauth.google_login_enabled",
        "google_login_enabled",
        args.google_login_enabled,
    )?;
    let microsoft_client_id = r.optional::<String>(
        "oauth.microsoft_client_id",
        "microsoft_client_id",
        args.microsoft_client_id.clone(),
    )?;
    let microsoft_client_secret = r.secret(
        "oauth.microsoft_client_secret",
        "microsoft_client_secret",
        args.microsoft_client_secret.clone(),
    );
    let microsoft_tenant = r.scalar(
        "oauth.microsoft_tenant",
        "microsoft_tenant",
        args.microsoft_tenant.clone(),
    )?;
    let microsoft_login_enabled = r.scalar(
        "oauth.microsoft_login_enabled",
        "microsoft_login_enabled",
        args.microsoft_login_enabled,
    )?;
    let oauth_redirect_path = r.scalar(
        "oauth.redirect_path",
        "oauth_redirect_path",
        args.oauth_redirect_path.clone(),
    )?;

    // ── transactional mail ──────────────────────────────────────────────────
    let smtp_url = r.secret("mail.smtp_url", "smtp_url", args.smtp_url.clone());
    let mut smtp_host =
        r.optional::<String>("mail.smtp_host", "smtp_host", args.smtp_host.clone())?;
    let mut smtp_port = r.scalar("mail.smtp_port", "smtp_port", args.smtp_port)?;
    let mut smtp_username = r.optional::<String>(
        "mail.smtp_username",
        "smtp_username",
        args.smtp_username.clone(),
    )?;
    let mut smtp_password = r.secret(
        "mail.smtp_password",
        "smtp_password",
        args.smtp_password.clone(),
    );
    let mut smtp_tls = r.scalar("mail.smtp_tls", "smtp_tls", args.smtp_tls.clone())?;
    if let Some(url) = &smtp_url {
        let relay = relay::parse(url)?;
        smtp_host = Some(relay.host);
        smtp_port = relay.port;
        smtp_username = relay.username;
        smtp_password = relay.password;
        relay.tls.clone_into(&mut smtp_tls);
    }
    let mail_from = r.optional::<String>("mail.from", "mail_from", args.mail_from.clone())?;
    let mail_from_name = r.optional::<String>(
        "mail.from_name",
        "mail_from_name",
        args.mail_from_name.clone(),
    )?;
    let mail_reply_to =
        r.optional::<String>("mail.reply_to", "mail_reply_to", args.mail_reply_to.clone())?;

    // ── egress ──────────────────────────────────────────────────────────────
    let egress_allow_private = r.scalar(
        "egress.allow_private",
        "egress_allow_private",
        args.egress_allow_private,
    )?;
    let egress_allow_cidrs = r.list(
        "egress.allow_cidrs",
        "egress_allow_cidrs",
        args.egress_allow_cidrs.clone(),
    );
    let egress_deny_cidrs = r.list(
        "egress.deny_cidrs",
        "egress_deny_cidrs",
        args.egress_deny_cidrs.clone(),
    );
    let egress_allow_ports_mail = r.list(
        "egress.allow_ports_mail",
        "egress_allow_ports_mail",
        args.egress_allow_ports_mail
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    let egress_max_redirects = r.scalar(
        "egress.max_redirects",
        "egress_max_redirects",
        args.egress_max_redirects,
    )?;
    let egress_max_response_bytes = r.scalar(
        "egress.max_response_bytes",
        "egress_max_response_bytes",
        args.egress_max_response_bytes,
    )?;
    let egress_timeout = r.scalar(
        "egress.timeout",
        "egress_timeout",
        HumanDuration(args.egress_timeout),
    )?;
    let outbound_proxy_url = r.optional::<String>(
        "egress.outbound_proxy_url",
        "outbound_proxy_url",
        args.outbound_proxy_url.clone(),
    )?;
    let offline_mode = r.scalar("egress.offline_mode", "offline_mode", args.offline_mode)?;
    let dns_resolvers = r.list(
        "egress.dns_resolvers",
        "dns_resolvers",
        args.dns_resolvers.clone(),
    );
    let dns_timeout = r.scalar(
        "egress.dns_timeout",
        "dns_timeout",
        HumanDuration(args.dns_timeout),
    )?;
    let extra_ca_bundle = r.optional::<String>(
        "egress.extra_ca_bundle",
        "extra_ca_bundle",
        args.extra_ca_bundle
            .as_ref()
            .map(|p| p.display().to_string()),
    )?;

    // ── billing ─────────────────────────────────────────────────────────────
    let billing_enabled = r.scalar("billing.enabled", "billing_enabled", args.billing_enabled)?;
    let stripe_secret_key = r.secret(
        "billing.stripe_secret_key",
        "stripe_secret_key",
        args.stripe_secret_key.clone(),
    );
    let stripe_publishable_key = r.optional::<String>(
        "billing.stripe_publishable_key",
        "stripe_publishable_key",
        args.stripe_publishable_key.clone(),
    )?;
    let stripe_webhook_secret = r.secret(
        "billing.stripe_webhook_secret",
        "stripe_webhook_secret",
        args.stripe_webhook_secret.clone(),
    );
    let billing_plans_path = r.optional::<String>(
        "billing.plans_path",
        "billing_plans_path",
        args.billing_plans_path
            .as_ref()
            .map(|p| p.display().to_string()),
    )?;
    let billing_portal_enabled = r.scalar(
        "billing.portal_enabled",
        "billing_portal_enabled",
        args.billing_portal_enabled,
    )?;
    let billing_trial_days = r.scalar(
        "billing.trial_days",
        "billing_trial_days",
        args.billing_trial_days,
    )?;
    let billing_grace_period = r.scalar(
        "billing.grace_period",
        "billing_grace_period",
        HumanDuration(args.billing_grace_period),
    )?;

    // ── AI ──────────────────────────────────────────────────────────────────
    let llm_provider = r.scalar("llm.provider", "llm_provider", args.llm_provider.clone())?;
    let llm_base_url =
        r.optional::<String>("llm.base_url", "llm_base_url", args.llm_base_url.clone())?;
    let llm_api_key = r.secret("llm.api_key", "llm_api_key", args.llm_api_key.clone());
    let llm_model = r.optional::<String>("llm.model", "llm_model", args.llm_model.clone())?;
    let llm_timeout = r.scalar(
        "llm.timeout",
        "llm_timeout",
        HumanDuration(args.llm_timeout),
    )?;
    let llm_max_monthly_calls = r.scalar(
        "llm.max_monthly_calls",
        "llm_max_monthly_calls",
        args.llm_max_monthly_calls,
    )?;
    let allow_workspace_provider_keys = r.scalar(
        "llm.allow_workspace_provider_keys",
        "allow_workspace_provider_keys",
        args.allow_workspace_provider_keys,
    )?;

    // ── storage ─────────────────────────────────────────────────────────────
    let storage_provider = r.scalar(
        "storage.provider",
        "storage_provider",
        args.storage_provider.clone(),
    )?;
    let storage_path = r.optional::<String>(
        "storage.path",
        "storage_path",
        args.storage_path.as_ref().map(|p| p.display().to_string()),
    )?;
    let s3_endpoint = r.optional::<String>(
        "storage.s3_endpoint",
        "s3_endpoint",
        args.s3_endpoint.clone(),
    )?;
    let s3_region =
        r.optional::<String>("storage.s3_region", "s3_region", args.s3_region.clone())?;
    let s3_bucket =
        r.optional::<String>("storage.s3_bucket", "s3_bucket", args.s3_bucket.clone())?;
    let s3_access_key_id = r.optional::<String>(
        "storage.s3_access_key_id",
        "s3_access_key_id",
        args.s3_access_key_id.clone(),
    )?;
    let s3_secret_access_key = r.secret(
        "storage.s3_secret_access_key",
        "s3_secret_access_key",
        args.s3_secret_access_key.clone(),
    );
    let s3_force_path_style = r.scalar(
        "storage.s3_force_path_style",
        "s3_force_path_style",
        args.s3_force_path_style,
    )?;
    let max_upload_bytes = r.scalar(
        "storage.max_upload_bytes",
        "max_upload_bytes",
        args.max_upload_bytes,
    )?;
    let max_import_rows = r.scalar(
        "storage.max_import_rows",
        "max_import_rows",
        args.max_import_rows,
    )?;

    // ── observability ───────────────────────────────────────────────────────
    let log_level = r.scalar(
        "observability.log_level",
        "log_level",
        args.log_level.clone(),
    )?;
    let log_format_text = r.scalar(
        "observability.log_format",
        "log_format",
        args.log_format.clone(),
    )?;
    let metrics_enabled = r.scalar(
        "observability.metrics_enabled",
        "metrics_enabled",
        args.metrics_enabled,
    )?;
    let metrics_bind_addr = r.scalar(
        "observability.metrics_bind_addr",
        "metrics_bind_addr",
        args.metrics_bind_addr,
    )?;
    let metrics_token = r.secret(
        "observability.metrics_token",
        "metrics_token",
        args.metrics_token.clone(),
    );
    let health_detail_token = r.secret(
        "observability.health_detail_token",
        "health_detail_token",
        args.health_detail_token.clone(),
    );
    let otlp_endpoint = r.optional::<String>(
        "observability.otlp_endpoint",
        "otlp_endpoint",
        args.otlp_endpoint.clone(),
    )?;
    let otel_service_name = r.scalar(
        "observability.otel_service_name",
        "otel_service_name",
        args.otel_service_name.clone(),
    )?;
    let otel_sample_ratio = r.scalar(
        "observability.otel_sample_ratio",
        "otel_sample_ratio",
        args.otel_sample_ratio,
    )?;
    let sentry_dsn = r.secret(
        "observability.sentry_dsn",
        "sentry_dsn",
        args.sentry_dsn.clone(),
    );

    // ── http and features ───────────────────────────────────────────────────
    let cors_allowed_origins = r.list(
        "http.cors_allowed_origins",
        "cors_allowed_origins",
        args.cors_allowed_origins.clone(),
    );
    let api_rate_limit = r.scalar("http.api_rate_limit", "api_rate_limit", args.api_rate_limit)?;
    let ui_rate_limit = r.scalar("http.ui_rate_limit", "ui_rate_limit", args.ui_rate_limit)?;
    let anon_rate_limit = r.scalar(
        "http.anon_rate_limit",
        "anon_rate_limit",
        args.anon_rate_limit,
    )?;
    let tracking_enabled = r.scalar(
        "features.tracking_enabled",
        "tracking_enabled",
        args.tracking_enabled,
    )?;
    let acme_enabled = r.scalar("features.acme_enabled", "acme_enabled", args.acme_enabled)?;
    let acme_email =
        r.optional::<String>("features.acme_email", "acme_email", args.acme_email.clone())?;
    let acme_directory_url = r.optional::<String>(
        "features.acme_directory_url",
        "acme_directory_url",
        args.acme_directory_url.clone(),
    )?;
    let acme_cache_dir = r.optional::<String>(
        "features.acme_cache_dir",
        "acme_cache_dir",
        args.acme_cache_dir
            .as_ref()
            .map(|p| p.display().to_string()),
    )?;
    let tracking_tls_bind_addr = r.optional::<std::net::SocketAddr>(
        "features.tracking_tls_bind_addr",
        "tracking_tls_bind_addr",
        args.tracking_tls_bind_addr,
    )?;
    let tracking_max_domains = r.scalar(
        "features.tracking_max_domains",
        "tracking_max_domains",
        args.tracking_max_domains,
    )?;
    let enable_public_share_links = r.scalar(
        "features.public_share_links",
        "enable_public_share_links",
        args.enable_public_share_links,
    )?;
    let share_link_ttl = r.scalar(
        "features.share_link_ttl",
        "share_link_ttl",
        HumanDuration(args.share_link_ttl),
    )?;
    let enable_mcp_server = r.scalar(
        "features.mcp_enabled",
        "enable_mcp_server",
        args.enable_mcp_server,
    )?;
    let mcp_bind_addr = r.scalar(
        "features.mcp_bind_addr",
        "mcp_bind_addr",
        args.mcp_bind_addr,
    )?;
    let default_timezone = r.scalar(
        "features.default_timezone",
        "default_timezone",
        args.default_timezone.clone(),
    )?;
    let max_workspaces = r.scalar(
        "features.max_workspaces",
        "max_workspaces",
        args.max_workspaces,
    )?;
    let max_mailboxes = r.scalar(
        "features.max_mailboxes",
        "max_mailboxes",
        args.max_mailboxes,
    )?;
    let allow_insecure_mailbox_tls = r.scalar(
        "features.allow_insecure_mailbox_tls",
        "allow_insecure_mailbox_tls",
        args.allow_insecure_mailbox_tls,
    )?;

    let entries = r.entries;

    // ── validation ──────────────────────────────────────────────────────────
    let public_url = resolve_public_url(
        public_url_text.as_deref(),
        allow_insecure_public_url,
        &mut warnings,
    )?;
    let mode = match mode_text.as_str() {
        "run" => RunMode::Run,
        "serve" => RunMode::Serve,
        "worker" => RunMode::Worker,
        other => bail!(
            "TP_MODE is `{other}`. It must be one of: run, serve, worker.\n\n  \
             `run` is the default and is what the compose file uses: HTTP, scheduler and\n  \
             workers in one process."
        ),
    };
    let log_format = match log_format_text.as_str() {
        "pretty" => LogFormat::Pretty,
        "compact" => LogFormat::Compact,
        "json" => LogFormat::Json,
        other => bail!("TP_LOG_FORMAT is `{other}`. It must be one of: pretty, compact, json."),
    };

    let database_url = match database_url {
        Some(url) => url,
        None if require_secrets => bail!(missing_database_url()),
        None => SecretString::from(String::new()),
    };

    let (encryption_keys, encryption_key_was_generated) = resolve_encryption_keys(
        encryption_key.as_ref(),
        allow_generated_key,
        &data_dir,
        require_secrets,
        &mut warnings,
    )?;

    let trusted_proxies = parse_cidrs("TP_TRUSTED_PROXIES", &trusted_proxy_text)?;
    let egress_allow = parse_cidrs("TP_EGRESS_ALLOW_CIDRS", &egress_allow_cidrs)?;
    let egress_deny = parse_cidrs("TP_EGRESS_DENY_CIDRS", &egress_deny_cidrs)?;

    let mail_ports: Vec<u16> = egress_allow_ports_mail
        .iter()
        .filter_map(|port| port.parse().ok())
        .collect();

    let dns_resolver_addrs: Vec<std::net::SocketAddr> = dns_resolvers
        .iter()
        .filter_map(|addr| addr.parse().ok())
        .collect();
    if dns_resolver_addrs.len() != dns_resolvers.len() {
        bail!(
            "TP_DNS_RESOLVERS must be host:port pairs, e.g. 1.1.1.1:53,9.9.9.9:53.\n  \
             A resolver without a port is the usual mistake."
        );
    }

    if default_timezone.parse::<chrono_tz::Tz>().is_err() {
        bail!(
            "TP_DEFAULT_TIMEZONE is `{default_timezone}`, which is not an IANA time zone.\n  \
             Use a name such as Europe/Paris, or remove the setting to use UTC."
        );
    }

    if metrics_enabled && !metrics_bind_addr.ip().is_loopback() && metrics_token.is_none() {
        bail!(
            "TP_METRICS_BIND_ADDR is {metrics_bind_addr}, which is not loopback, and\n  \
             TP_METRICS_TOKEN is not set.\n\n  \
             The Prometheus exposition names every mailbox count, queue depth and error\n  \
             rate on this instance. Set TP_METRICS_TOKEN, or bind it to 127.0.0.1."
        );
    }

    if !allow_password_login && oidc_issuer_url.is_none() {
        bail!(
            "TP_ALLOW_PASSWORD_LOGIN is false and no OIDC issuer is configured.\n\n  \
             That combination leaves no way to log in at all. Configure\n  \
             TP_OIDC_ISSUER_URL first, verify a login works, and only then turn password\n  \
             login off."
        );
    }

    if require_email_verification && smtp_host.is_none() {
        bail!(
            "TP_REQUIRE_EMAIL_VERIFICATION is true but no transactional SMTP is configured.\n\n  \
             Nobody could complete a verification, so nobody could log in. Configure\n  \
             TP_SMTP_URL (or TP_SMTP_HOST and TP_MAIL_FROM) first."
        );
    }

    if smtp_host.is_some() && mail_from.is_none() {
        bail!(
            "SMTP is configured but TP_MAIL_FROM is not set.\n\n  \
             Every message needs a From address, and a relay will reject one without it."
        );
    }

    if egress_allow_private {
        warnings.push(
            "TP_EGRESS_ALLOW_PRIVATE is on: a workspace member can point the mailbox \
             connector or a webhook at your internal network. Prefer TP_EGRESS_ALLOW_CIDRS \
             naming exactly the hosts that must be reachable."
                .to_owned(),
        );
    }
    if !trusted_proxies.is_empty() && public_url.scheme() == "http" {
        warnings.push(
            "TP_TRUSTED_PROXIES is set but TP_PUBLIC_URL is http://. If a proxy terminates \
             TLS in front of this instance, the public URL should be its https:// address \
             or every generated link will be wrong."
                .to_owned(),
        );
    }
    if billing_enabled && stripe_secret_key.is_none() {
        warnings.push(
            "TP_BILLING_ENABLED is true but STRIPE_SECRET_KEY is not set. Billing endpoints \
             will refuse every request until it is."
                .to_owned(),
        );
    }

    let storage_path = storage_path.map_or_else(|| data_dir.join("storage"), PathBuf::from);

    let config = AppConfig {
        public_url,
        bind_addr,
        data_dir: data_dir.clone(),
        mode,
        trusted_proxies,
        shutdown_timeout: shutdown_timeout.0,
        database: tp_db::DatabaseConfig {
            url: database_url,
            migration_url: database_migration_url,
            max_connections: database_max_connections,
            min_connections: database_min_connections,
            acquire_timeout: database_acquire_timeout.0,
            statement_timeout: database_statement_timeout.0,
            statement_cache: database_statement_cache,
            connect_timeout: db_connect_timeout.0,
            ssl_root_cert: db_ssl_root_cert.map(PathBuf::from),
            worker_concurrency,
            http_pool: None,
            auto_migrate,
        },
        security: SecurityConfig {
            encryption_keys,
            encryption_key_was_generated,
            disable_registration,
            allow_password_login,
            require_email_verification,
            password_min_length,
            password_breach_check,
            session_idle_timeout: session_idle_timeout.0,
            session_absolute_timeout: session_absolute_timeout.0,
            session_max_per_user,
            enforce_2fa,
            login_max_attempts,
            login_attempt_window: login_attempt_window.0,
            login_lockout_duration: login_lockout_duration.0,
            bootstrap_token,
            internal_token,
            oidc: build_oidc(
                oidc_issuer_url,
                oidc_client_id,
                oidc_client_secret,
                &oidc_scopes,
                oidc_display_name,
                oidc_auto_provision,
                oidc_allowed_email_domains,
                oidc_admin_groups,
                oidc_redirect_path,
            )?,
            oauth: OAuthConfig {
                google_client_id,
                google_client_secret,
                google_login_enabled,
                microsoft_client_id,
                microsoft_client_secret,
                microsoft_tenant,
                microsoft_login_enabled,
                redirect_path: oauth_redirect_path,
            },
        },
        worker: WorkerConfig {
            concurrency: worker_concurrency,
            poll_interval: worker_poll_interval.0,
            lease_duration: job_lease_duration.0,
            max_attempts: job_max_attempts,
            scheduler_enabled,
            imap_idle_enabled,
            imap_idle_max_connections,
            imap_poll_interval: imap_poll_interval.0,
            smtp_connect_timeout: smtp_connect_timeout.0,
            smtp_command_timeout: smtp_command_timeout.0,
        },
        http: HttpConfig {
            cors_allowed_origins,
            max_body_bytes: 1024 * 1024,
            max_upload_bytes: usize::try_from(max_upload_bytes).unwrap_or(usize::MAX),
            request_timeout: std::time::Duration::from_secs(30),
            rate_limits: RateLimitConfig {
                api_per_minute: api_rate_limit,
                ui_per_minute: ui_rate_limit,
                anon_per_minute: anon_rate_limit,
            },
        },
        observability: ObservabilityConfig {
            log_level,
            log_format,
            metrics_enabled,
            metrics_bind_addr: Some(metrics_bind_addr),
            metrics_token,
            health_detail_token,
            otlp_endpoint: parse_optional_url("TP_OTLP_ENDPOINT", otlp_endpoint.as_deref())?,
            otel_service_name,
            otel_sample_ratio,
            sentry_dsn,
        },
        mail: MailConfig {
            smtp_host,
            smtp_port,
            smtp_username,
            smtp_password,
            smtp_tls,
            from_address: mail_from,
            from_name: mail_from_name,
            reply_to: mail_reply_to,
        },
        billing: BillingConfig {
            enabled: billing_enabled,
            stripe_secret_key,
            stripe_publishable_key,
            stripe_webhook_secret,
            plans_path: billing_plans_path.map(PathBuf::from),
            portal_enabled: billing_portal_enabled,
            trial_days: billing_trial_days,
            grace_period: billing_grace_period.0,
        },
        llm: LlmConfig {
            provider: llm_provider,
            base_url: parse_optional_url("TP_LLM_BASE_URL", llm_base_url.as_deref())?,
            api_key: llm_api_key,
            model: llm_model,
            timeout: llm_timeout.0,
            max_monthly_calls: llm_max_monthly_calls,
            allow_workspace_provider_keys,
        },
        egress: EgressConfig {
            allow_private: egress_allow_private,
            allow_cidrs: egress_allow,
            deny_cidrs: egress_deny,
            allow_ports_mail: mail_ports,
            max_redirects: egress_max_redirects,
            max_response_bytes: egress_max_response_bytes,
            timeout: egress_timeout.0,
            outbound_proxy_url: parse_optional_url(
                "TP_OUTBOUND_PROXY_URL",
                outbound_proxy_url.as_deref(),
            )?,
            offline_mode,
            dns_resolvers: dns_resolver_addrs,
            dns_timeout: dns_timeout.0,
            extra_ca_bundle: extra_ca_bundle.map(PathBuf::from),
        },
        storage: StorageConfig {
            provider: storage_provider,
            path: storage_path,
            s3_endpoint: parse_optional_url("TP_S3_ENDPOINT", s3_endpoint.as_deref())?,
            s3_region,
            s3_bucket,
            s3_access_key_id,
            s3_secret_access_key,
            s3_force_path_style,
            max_import_rows,
        },
        features: FeatureConfig {
            tracking_enabled,
            acme_enabled,
            acme_email,
            acme_directory_url: parse_optional_url(
                "TP_ACME_DIRECTORY_URL",
                acme_directory_url.as_deref(),
            )?,
            acme_cache_dir: acme_cache_dir
                .map(PathBuf::from)
                .or_else(|| Some(data_dir.join("acme"))),
            tracking_tls_bind_addr,
            tracking_max_domains,
            public_share_links: enable_public_share_links,
            share_link_ttl: share_link_ttl.0,
            mcp_enabled: enable_mcp_server,
            mcp_bind_addr: Some(mcp_bind_addr),
            default_timezone,
            max_workspaces,
            max_mailboxes,
            allow_insecure_mailbox_tls,
        },
    };

    if acme_enabled && config.features.acme_email.is_none() {
        bail!(
            "TP_ACME_ENABLED is true but TP_ACME_EMAIL is not set.\n\n  \
             Certificate authorities require a contact address on the account, and issuance\n  \
             fails without one."
        );
    }

    Ok(Effective {
        config,
        entries,
        warnings,
        config_file: config_file.map(Path::to_path_buf),
    })
}

/// A duration that round-trips through `Display` and `FromStr` in the human form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HumanDuration(std::time::Duration);

impl fmt::Display for HumanDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", humantime::format_duration(self.0))
    }
}

impl std::str::FromStr for HumanDuration {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        args::parse_duration(text).map(Self)
    }
}

fn resolve_public_url(
    text: Option<&str>,
    allow_insecure: bool,
    warnings: &mut Vec<String>,
) -> Result<url::Url> {
    let Some(text) = text else {
        bail!(missing_public_url());
    };
    let trimmed = text.trim().trim_end_matches('/');
    let url = url::Url::parse(trimmed).with_context(|| {
        format!(
            "TP_PUBLIC_URL is `{trimmed}`, which is not a URL.\n\n  \
             It must include the scheme and no trailing slash, e.g.\n  \
             TP_PUBLIC_URL=https://mail.example.com"
        )
    })?;

    if !matches!(url.scheme(), "http" | "https") {
        bail!(
            "TP_PUBLIC_URL uses the `{}` scheme. It must be http or https.",
            url.scheme()
        );
    }
    if url.host_str().is_none() {
        bail!(
            "TP_PUBLIC_URL has no host. It must be an absolute URL, e.g. https://mail.example.com"
        );
    }

    let loopback = url.host_str().is_some_and(|host| {
        matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
            || host.ends_with(".localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });

    if url.scheme() == "http" && !loopback {
        if !allow_insecure {
            bail!(
                "TP_PUBLIC_URL is `{url}`, which is plain HTTP on a non-loopback host.\n\n  \
                 Session cookies cannot be marked Secure, tracking and unsubscribe links are\n  \
                 sent to recipients over HTTP, and the failure mode is silent — everything\n  \
                 appears to work while sessions are interceptable.\n\n  \
                 Put TLS in front of this instance and set the https:// address here, or, if\n  \
                 you genuinely intend plain HTTP on a private network, set\n  \
                 TP_ALLOW_INSECURE_PUBLIC_URL=true."
            );
        }
        warnings.push(format!(
            "TP_PUBLIC_URL is `{url}` — plain HTTP on a non-loopback host, permitted by \
             TP_ALLOW_INSECURE_PUBLIC_URL. Session cookies are not Secure."
        ));
    }
    Ok(url)
}

fn missing_public_url() -> String {
    "TP_PUBLIC_URL is not set.\n\n  \
     This is the exact URL people will open. OAuth redirect URIs, invitation and\n  \
     password-reset links, unsubscribe links and the cookie Secure decision are all\n  \
     derived from it, so a wrong value produces links that go nowhere.\n\n  \
     Set it in your .env:\n  \
     \x20                  TP_PUBLIC_URL=https://mail.example.com\n\n  \
     For a local trial:   TP_PUBLIC_URL=http://localhost:4020\n\n  \
     Docs: docs/self-host/configuration.md"
        .to_owned()
}

fn missing_database_url() -> String {
    "DATABASE_URL is not set.\n\n  \
     The application needs a PostgreSQL connection string for a plain, non-superuser\n  \
     role. The bundled compose file sets this for you from POSTGRES_PASSWORD.\n\n  \
     Set it in your .env:\n  \
     \x20                  DATABASE_URL=postgres://outhey:<password>@db:5432/outhey\n\n  \
     Docs: docs/self-host/configuration.md"
        .to_owned()
}

/// Parse, validate, or generate the encryption keyring.
fn resolve_encryption_keys(
    supplied: Option<&SecretString>,
    allow_generated: bool,
    data_dir: &Path,
    require: bool,
    warnings: &mut Vec<String>,
) -> Result<(Vec<tp_app::config::EncryptionKey>, bool)> {
    if let Some(secret) = supplied {
        let keys = keys::parse(secret.expose_secret()).map_err(|error| anyhow!("{error}"))?;
        return Ok((keys, false));
    }

    if !require {
        // `outhey config` must print a configuration before the key exists.
        return Ok((Vec::new(), false));
    }

    if !allow_generated {
        bail!("{}", keys::KeyError::Missing);
    }

    let path = data_dir.join("encryption.key");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let keys = keys::parse(existing.trim()).map_err(|error| {
            anyhow!(
                "the generated key in {} is not usable: {error}",
                path.display()
            )
        })?;
        warnings.push(generated_key_warning(&path));
        return Ok((keys, true));
    }

    // Generate one, and say so loudly. This keeps `docker compose up` working
    // with an unedited .env — matching the ergonomics people expect — without
    // ever running on a *published* key, which is the defect this replaces.
    let generated = generate_key(&path)?;
    let keys = keys::parse(&generated).map_err(|error| anyhow!("{error}"))?;
    warnings.push(generated_key_warning(&path));
    Ok((keys, true))
}

fn generated_key_warning(path: &Path) -> String {
    format!(
        "This instance generated its own encryption key and stored it in {}. \
         Copy it into your .env as TP_ENCRYPTION_KEY and back it up. If you lose this \
         volume, every connected mailbox must be reconnected.",
        path.display()
    )
}

fn generate_key(path: &Path) -> Result<String> {
    use base64::Engine as _;
    use std::io::Read as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating the data directory {}", parent.display()))?;
    }

    let mut buf = [0u8; keys::REQUIRED_BYTES];
    std::fs::File::open("/dev/urandom")
        .context("opening /dev/urandom to generate an encryption key")?
        .read_exact(&mut buf)
        .context("reading from /dev/urandom")?;
    let value = format!(
        "v1:{}",
        base64::engine::general_purpose::STANDARD.encode(buf)
    );

    std::fs::write(path, format!("{value}\n"))
        .with_context(|| format!("writing the generated key to {}", path.display()))?;
    restrict(path)?;
    Ok(value)
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting 0600 on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "one argument per OIDC setting; a struct here would only move the list"
)]
fn build_oidc(
    issuer_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
    scopes: &str,
    display_name: String,
    auto_provision: bool,
    allowed_email_domains: Vec<String>,
    admin_groups: Vec<String>,
    redirect_path: String,
) -> Result<Option<OidcConfig>> {
    let Some(issuer) = issuer_url else {
        return Ok(None);
    };
    let issuer_url = url::Url::parse(&issuer)
        .with_context(|| format!("TP_OIDC_ISSUER_URL is `{issuer}`, which is not a URL"))?;
    if issuer_url.scheme() != "https"
        || issuer_url.host_str().is_none()
        || !issuer_url.username().is_empty()
        || issuer_url.password().is_some()
        || issuer_url.query().is_some()
        || issuer_url.fragment().is_some()
        || issuer.len() > 512
    {
        bail!("Set TP_OIDC_ISSUER_URL to an HTTPS issuer without credentials, query or fragment.");
    }
    if !(redirect_path == "/api/v1/auth/oidc/callback"
        || (redirect_path.starts_with("/auth/")
            && redirect_path.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            })))
    {
        bail!("Set TP_OIDC_REDIRECT_PATH to /auth/oidc/callback or another path under /auth/.");
    }
    let Some(client_id) = client_id.filter(|value| !value.trim().is_empty()) else {
        bail!(
            "TP_OIDC_ISSUER_URL is set but TP_OIDC_CLIENT_ID is not.\n\n  \
             Single sign-on needs both. Run `outhey doctor` to print the exact redirect\n  \
             URI to register with your provider."
        );
    };
    if auto_provision && allowed_email_domains.is_empty() {
        // Not fatal — an operator may genuinely run an issuer that only their
        // own people can authenticate against — but it is worth saying.
        tracing::warn!(
            "TP_OIDC_AUTO_PROVISION is on with no TP_OIDC_ALLOWED_EMAIL_DOMAINS: anybody \
             your identity provider will authenticate gets an account here"
        );
    }
    Ok(Some(OidcConfig {
        issuer_url: issuer,
        client_id,
        client_secret,
        scopes: scopes.split_whitespace().map(str::to_owned).collect(),
        display_name,
        auto_provision,
        allowed_email_domains,
        admin_groups,
        redirect_path,
    }))
}

fn parse_cidrs(name: &str, values: &[String]) -> Result<Vec<TrustedProxy>> {
    values
        .iter()
        .map(|text| {
            TrustedProxy::parse(text)
                .map_err(|error| anyhow!("{name} contains `{text}`, which is not a CIDR: {error}"))
        })
        .collect()
}

fn parse_optional_url(name: &str, value: Option<&str>) -> Result<Option<url::Url>> {
    value
        .map(|text| {
            url::Url::parse(text).with_context(|| format!("{name} is `{text}`, which is not a URL"))
        })
        .transpose()
}

/// Variables this binary really does read, but not through [`ConfigArgs`].
///
/// [`unknown_env_warnings`] decides "nothing reads it" by asking clap, so a
/// setting read with a bare `std::env::var` somewhere else looks unread and
/// earns a warning that is the exact opposite of the truth. These eight are
/// read by `tp_app::services::billing_crypto::CryptoBillingConfig::from_env`.
///
/// Observed before this list existed: with `TP_CRYPTO_BILLING_PROVIDER=btcpay`
/// set, `outhey config` printed "`TP_CRYPTO_BILLING_PROVIDER` is set but
/// nothing reads it" — telling an operator their payment settings were being
/// ignored at the moment they switched payments on, when in fact they were
/// live. `tests/config_documented.rs` pins this list against the source that
/// reads them, so deleting a setting there cannot leave a stale exemption here.
///
/// The honest fix is to move these into `ConfigArgs` like every other setting,
/// which would delete this list. That is a change to the crypto service's
/// configuration seam rather than to the warning, so it is left as its own job.
const READ_OUTSIDE_CONFIG_ARGS: &[&str] = &[
    "TP_CRYPTO_BILLING_API_KEY",
    "TP_CRYPTO_BILLING_CONFIRMATIONS",
    "TP_CRYPTO_BILLING_EXPIRY_MINUTES",
    "TP_CRYPTO_BILLING_PROVIDER",
    "TP_CRYPTO_BILLING_STORE_ID",
    "TP_CRYPTO_BILLING_UNDERPAYMENT_TOLERANCE_BPS",
    "TP_CRYPTO_BILLING_URL",
    "TP_CRYPTO_BILLING_WEBHOOK_SECRET",
];

/// Warn about `TP_*` variables nothing reads.
///
/// A typo in `TP_DISABLE_REGISTRATON` silently leaves registration open. That is
/// exactly the failure this catches, which is why it names the closest known
/// variable rather than only saying "unknown".
fn unknown_env_warnings(known: &BTreeMap<String, String>) -> Vec<String> {
    let known_names: Vec<&str> = known.values().map(String::as_str).collect();
    // Suggestions are drawn from the settings that are read, which is a wider
    // set than the ones clap declares. `TP_CRYPTO_BILLING_PROVDER` is a typo
    // worth correcting even though its target never reaches `ConfigArgs`.
    let suggestable: Vec<&str> = known_names
        .iter()
        .copied()
        .chain(READ_OUTSIDE_CONFIG_ARGS.iter().copied())
        .collect();
    let mut warnings = Vec::new();
    for (name, _) in std::env::vars() {
        if !name.starts_with("TP_") || known_names.contains(&name.as_str()) {
            continue;
        }
        // Compose-only variables are read by Docker, not by this binary.
        if matches!(
            name.as_str(),
            "TP_HTTP_PORT" | "TP_VERSION" | "TP_IMAGE" | "TP_PUBLIC_HOST"
        ) {
            continue;
        }
        // Read, but not through `ConfigArgs`, so `known` cannot see them.
        if READ_OUTSIDE_CONFIG_ARGS.contains(&name.as_str()) {
            continue;
        }
        match closest(&name, &suggestable) {
            Some(suggestion) => warnings.push(format!(
                "{name} is set but nothing reads it. Did you mean {suggestion}?"
            )),
            None => warnings.push(format!("{name} is set but nothing reads it.")),
        }
    }
    warnings.sort();
    warnings
}

/// The nearest known name within a small edit distance.
fn closest<'a>(name: &str, known: &[&'a str]) -> Option<&'a str> {
    known
        .iter()
        .map(|candidate| (*candidate, edit_distance(name, candidate)))
        .filter(|(_, distance)| *distance <= 3)
        .min_by_key(|(_, distance)| *distance)
        .map(|(candidate, _)| candidate)
}

/// Levenshtein distance, two rows at a time.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }

    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];

    for (i, ca) in a.iter().enumerate() {
        if let Some(slot) = current.first_mut() {
            *slot = i + 1;
        }
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let deletion = previous
                .get(j + 1)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let insertion = current
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let substitution = previous
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(cost);
            if let Some(slot) = current.get_mut(j + 1) {
                *slot = deletion.min(insertion).min(substitution);
            }
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous.last().copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_redacts_to_a_stable_comparable_digest() {
        let a = redact("postgres://user:hunter2@db/outhey");
        let b = redact("postgres://user:hunter2@db/outhey");
        assert_eq!(
            a, b,
            "the same secret must render the same in two environments"
        );
        assert_ne!(a, redact("postgres://user:different@db/outhey"));
        assert!(a.starts_with("<redacted: sha256:"));
        assert!(!a.contains("hunter2"));
        // 8 hex characters is enough to compare and far too few to attack.
        assert_eq!(a.len(), "<redacted: sha256:>".len() + 8);
    }

    #[test]
    fn the_overlay_reads_nested_paths_and_arrays() {
        let overlay = Overlay {
            table: Some(
                "[database]\nmax_connections = 40\n\n[egress]\nallow_cidrs = [\"10.0.0.0/8\"]\n"
                    .parse()
                    .expect("valid TOML"),
            ),
        };
        assert_eq!(
            overlay.get("database.max_connections").as_deref(),
            Some("40")
        );
        assert_eq!(
            overlay.get("egress.allow_cidrs").as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(overlay.get("database.nothing"), None);
        assert_eq!(overlay.get("nothing.at.all"), None);
    }

    #[test]
    fn an_empty_overlay_reads_nothing() {
        assert_eq!(Overlay::default().get("database.max_connections"), None);
    }

    #[test]
    fn a_typo_names_the_variable_it_probably_meant() {
        let known = ["TP_DISABLE_REGISTRATION", "TP_PUBLIC_URL", "TP_BIND_ADDR"];
        assert_eq!(
            closest("TP_DISABLE_REGISTRATON", &known),
            Some("TP_DISABLE_REGISTRATION"),
            "the missing-letter typo is the whole reason this exists"
        );
        assert_eq!(closest("TP_PUBLIC_URI", &known), Some("TP_PUBLIC_URL"));
        assert_eq!(closest("TP_SOMETHING_ENTIRELY_ELSE", &known), None);
    }

    #[test]
    fn edit_distance_is_correct_at_the_boundaries() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("abc", ""), 3);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("TP_MODE", "TP_MODE"), 0);
    }

    #[test]
    fn durations_round_trip_through_their_human_form() {
        for text in ["30s", "15m", "4h", "7d"] {
            let parsed: HumanDuration = text.parse().expect("parses");
            let rendered = parsed.to_string();
            let reparsed: HumanDuration = rendered.parse().expect("re-parses");
            assert_eq!(parsed, reparsed, "{text} rendered as {rendered}");
        }
    }

    #[test]
    fn a_public_url_must_be_absolute_with_a_web_scheme() {
        let mut warnings = Vec::new();
        assert!(resolve_public_url(None, false, &mut warnings).is_err());
        assert!(resolve_public_url(Some("mail.example.com"), false, &mut warnings).is_err());
        assert!(resolve_public_url(Some("ftp://mail.example.com"), false, &mut warnings).is_err());
        assert!(resolve_public_url(Some("https://mail.example.com"), false, &mut warnings).is_ok());
    }

    #[test]
    fn a_trailing_slash_is_stripped_so_links_never_double_up() {
        let mut warnings = Vec::new();
        let url = resolve_public_url(Some("https://mail.example.com/"), false, &mut warnings)
            .expect("valid");
        assert_eq!(url.as_str(), "https://mail.example.com/");
        // `Url` normalises the empty path to "/"; what matters is that the base
        // used for links has no double slash.
        assert_eq!(
            url.as_str().trim_end_matches('/'),
            "https://mail.example.com"
        );
    }

    #[test]
    fn plain_http_is_fine_on_loopback_and_refused_in_public() {
        let mut warnings = Vec::new();
        assert!(resolve_public_url(Some("http://localhost:4020"), false, &mut warnings).is_ok());
        assert!(resolve_public_url(Some("http://127.0.0.1:4020"), false, &mut warnings).is_ok());
        assert!(resolve_public_url(Some("http://app.localhost"), false, &mut warnings).is_ok());
        assert!(warnings.is_empty());

        let error = resolve_public_url(Some("http://mail.example.com"), false, &mut warnings)
            .expect_err("must refuse");
        let text = format!("{error}");
        assert!(text.contains("the failure mode is silent"));
        assert!(text.contains("TP_ALLOW_INSECURE_PUBLIC_URL=true"));
    }

    #[test]
    fn plain_http_in_public_is_allowed_with_an_explicit_opt_in_and_a_warning() {
        let mut warnings = Vec::new();
        assert!(resolve_public_url(Some("http://mail.example.com"), true, &mut warnings).is_ok());
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings
                .first()
                .is_some_and(|warning| warning.contains("not Secure"))
        );
    }

    #[test]
    fn the_missing_value_messages_name_what_to_do() {
        let public = missing_public_url();
        assert!(public.contains("TP_PUBLIC_URL is not set"));
        assert!(public.contains("TP_PUBLIC_URL=https://mail.example.com"));
        assert!(public.contains("docs/self-host/configuration.md"));

        let database = missing_database_url();
        assert!(database.contains("DATABASE_URL is not set"));
        assert!(database.contains("postgres://outhey:"));
    }

    #[test]
    fn toml_rendering_quotes_only_what_needs_quoting() {
        assert_eq!(toml_scalar("true"), "true");
        assert_eq!(toml_scalar("42"), "42");
        assert_eq!(toml_scalar("0.05"), "0.05");
        assert_eq!(toml_scalar("info,sqlx=warn"), "\"info,sqlx=warn\"");
        assert_eq!(toml_scalar("say \"hi\""), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn source_labels_are_the_ones_the_table_prints() {
        assert_eq!(Source::Default.label(), "default");
        assert_eq!(Source::File.label(), "file");
        assert_eq!(Source::Env.label(), "env");
        assert_eq!(Source::Flag.label(), "flag");
    }
}
