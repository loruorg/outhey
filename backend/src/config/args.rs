//! The clap surface — one field per setting, every one with an `env`.
//!
//! This struct is the **single source of truth** for the name, the environment
//! variable and the default of every setting. `--help` and the `.env` reference
//! are generated from it, so a documented `.env` cannot drift from the code —
//! and a documented `.env` that lies is worse than none.
//!
//! Names follow SPEC.md §7.10: all application config is `TP_*`, except
//! `DATABASE_*` (kept for tooling convention), `STRIPE_*` (vendor convention)
//! and the compose-only `POSTGRES_*`, which this binary never reads.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use secrecy::SecretString;

/// Parse a human duration: `30s`, `15m`, `4h`, `7d`, or a bare number of
/// seconds.
///
/// A bare number is accepted because `TP_SHUTDOWN_TIMEOUT=30` is what people
/// type, and refusing it to make a point would be the wrong trade.
pub(crate) fn parse_duration(text: &str) -> Result<std::time::Duration, String> {
    let trimmed = text.trim();
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Ok(std::time::Duration::from_secs(seconds));
    }
    humantime::parse_duration(trimmed).map_err(|error| {
        format!("`{trimmed}` is not a duration ({error}). Try 30s, 15m, 4h or 7d.")
    })
}

/// Parse a size: `25mb`, `512kb`, `1gb`, or a bare number of bytes.
pub(crate) fn parse_size(text: &str) -> Result<u64, String> {
    let trimmed = text.trim().to_lowercase();
    let (digits, multiplier) = if let Some(rest) = trimmed.strip_suffix("gb") {
        (rest, 1024 * 1024 * 1024)
    } else if let Some(rest) = trimmed.strip_suffix("mb") {
        (rest, 1024 * 1024)
    } else if let Some(rest) = trimmed.strip_suffix("kb") {
        (rest, 1024)
    } else if let Some(rest) = trimmed.strip_suffix('b') {
        (rest, 1)
    } else {
        (trimmed.as_str(), 1)
    };
    digits
        .trim()
        .parse::<u64>()
        .map(|value| value.saturating_mul(multiplier))
        .map_err(|_| format!("`{text}` is not a size. Try 512kb, 25mb or 1gb."))
}

/// Parse a boolean the way an operator writes one.
pub(crate) fn parse_bool(text: &str) -> Result<bool, String> {
    match text.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("`{other}` is not true or false")),
    }
}

/// Every setting, as clap sees it.
///
/// Values are `Option`/raw text here; parsing, the TOML overlay and validation
/// happen in [`super::load`]. Keeping this struct dumb is what lets the
/// provenance table say "this came from the environment" rather than guessing.
///
/// The many booleans are independent instance-wide switches, each with its own
/// `TP_*` variable and its own documented meaning. Folding them into enums would
/// break the one-to-one mapping that lets `--help` and the `.env` reference be
/// generated from this one struct.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per documented TP_* switch"
)]
#[derive(Debug, Clone, Args)]
#[command(next_help_heading = "Configuration")]
pub(crate) struct ConfigArgs {
    // ── Core, required ──────────────────────────────────────────────────────
    /// The exact URL people open. Scheme included, no trailing slash.
    ///
    /// The only URL setting: OAuth redirects, invite links, unsubscribe links
    /// and the cookie Secure decision are all derived from it.
    #[arg(long, env = "TP_PUBLIC_URL", global = true, value_name = "URL")]
    pub(crate) public_url: Option<String>,

    /// Master encryption key, `v<N>:<base64>`. Comma-separated during rotation.
    #[arg(long, env = "TP_ENCRYPTION_KEY", global = true, value_name = "KEY")]
    pub(crate) encryption_key: Option<SecretString>,

    /// PostgreSQL connection string for the application role.
    #[arg(long, env = "DATABASE_URL", global = true, value_name = "DSN")]
    pub(crate) database_url: Option<SecretString>,

    /// Listen address. Behind a host-level proxy, bind loopback.
    #[arg(
        long,
        env = "TP_BIND_ADDR",
        global = true,
        default_value = "0.0.0.0:3000"
    )]
    pub(crate) bind_addr: SocketAddr,

    /// Writable state outside Postgres. Must be on backed-up storage.
    #[arg(
        long,
        env = "TP_DATA_DIR",
        global = true,
        default_value = "/var/lib/outhey"
    )]
    pub(crate) data_dir: PathBuf,

    /// `run`, `serve` or `worker`. The subcommand overrides this.
    #[arg(long, env = "TP_MODE", global = true, default_value = "run")]
    pub(crate) mode: String,

    /// CIDRs whose X-Forwarded-For is believed. Empty trusts no proxy at all.
    #[arg(long, env = "TP_TRUSTED_PROXIES", global = true, value_delimiter = ',')]
    pub(crate) trusted_proxies: Vec<String>,

    /// Grace period on SIGTERM. Must be below the orchestrator's kill timeout.
    #[arg(long, env = "TP_SHUTDOWN_TIMEOUT", global = true, default_value = "30s", value_parser = parse_duration)]
    pub(crate) shutdown_timeout: std::time::Duration,

    /// Allow an `http://` public URL on a non-loopback host.
    #[arg(long, env = "TP_ALLOW_INSECURE_PUBLIC_URL", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) allow_insecure_public_url: bool,

    /// Generate an encryption key into the data directory when none is set.
    #[arg(long, env = "TP_ALLOW_GENERATED_KEY", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) allow_generated_key: bool,

    // ── Database ────────────────────────────────────────────────────────────
    /// Higher-privilege DSN used only for migrations.
    #[arg(
        long,
        env = "DATABASE_MIGRATION_URL",
        global = true,
        value_name = "DSN"
    )]
    pub(crate) database_migration_url: Option<SecretString>,

    /// Pool ceiling. Unset computes it from the roles this process runs.
    #[arg(long, env = "DATABASE_MAX_CONNECTIONS", global = true)]
    pub(crate) database_max_connections: Option<u32>,

    /// Warm connections held open.
    #[arg(
        long,
        env = "DATABASE_MIN_CONNECTIONS",
        global = true,
        default_value = "2"
    )]
    pub(crate) database_min_connections: u32,

    /// How long a task waits for a pooled connection.
    #[arg(long, env = "DATABASE_ACQUIRE_TIMEOUT", global = true, default_value = "10s", value_parser = parse_duration)]
    pub(crate) database_acquire_timeout: std::time::Duration,

    /// Applied with SET on connect. Bounds runaway queries.
    #[arg(long, env = "DATABASE_STATEMENT_TIMEOUT", global = true, default_value = "30s", value_parser = parse_duration)]
    pub(crate) database_statement_timeout: std::time::Duration,

    /// Prepared-statement cache. Must be 0 behind PgBouncer in transaction mode.
    #[arg(
        long,
        env = "DATABASE_STATEMENT_CACHE",
        global = true,
        default_value = "100"
    )]
    pub(crate) database_statement_cache: usize,

    /// How long to keep retrying a cold database.
    #[arg(long, env = "TP_DB_CONNECT_TIMEOUT", global = true, default_value = "60s", value_parser = parse_duration)]
    pub(crate) db_connect_timeout: std::time::Duration,

    /// CA bundle for a managed Postgres requiring verified TLS.
    #[arg(long, env = "TP_DB_SSL_ROOT_CERT", global = true)]
    pub(crate) db_ssl_root_cert: Option<PathBuf>,

    /// Apply pending migrations on boot.
    #[arg(long, env = "TP_AUTO_MIGRATE", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) auto_migrate: bool,

    // ── Workers and scheduler ───────────────────────────────────────────────
    /// Concurrent job slots. Sending is network-bound, so this may exceed cores.
    #[arg(
        long,
        env = "TP_WORKER_CONCURRENCY",
        global = true,
        default_value = "8"
    )]
    pub(crate) worker_concurrency: u32,

    /// Fallback poll when LISTEN/NOTIFY delivers nothing. The correctness path.
    #[arg(long, env = "TP_WORKER_POLL_INTERVAL", global = true, default_value = "2s", value_parser = parse_duration)]
    pub(crate) worker_poll_interval: std::time::Duration,

    /// How long a claimed job stays claimed.
    #[arg(long, env = "TP_JOB_LEASE_DURATION", global = true, default_value = "5m", value_parser = parse_duration)]
    pub(crate) job_lease_duration: std::time::Duration,

    /// Retries before dead-lettering.
    #[arg(long, env = "TP_JOB_MAX_ATTEMPTS", global = true, default_value = "5")]
    pub(crate) job_max_attempts: u32,

    /// Run the scheduler in this process. It is idempotent and lock-guarded.
    #[arg(long, env = "TP_SCHEDULER_ENABLED", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) scheduler_enabled: bool,

    /// Long-lived IMAP IDLE per mailbox for near-real-time reply detection.
    #[arg(long, env = "TP_IMAP_IDLE_ENABLED", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) imap_idle_enabled: bool,

    /// Ceiling on concurrent IDLE sockets. Beyond it, mailboxes are polled.
    #[arg(
        long,
        env = "TP_IMAP_IDLE_MAX_CONNECTIONS",
        global = true,
        default_value = "250"
    )]
    pub(crate) imap_idle_max_connections: u32,

    /// Poll interval for mailboxes not on IDLE.
    #[arg(long, env = "TP_IMAP_POLL_INTERVAL", global = true, default_value = "2m", value_parser = parse_duration)]
    pub(crate) imap_poll_interval: std::time::Duration,

    /// Per-connection SMTP timeout.
    #[arg(long, env = "TP_SMTP_CONNECT_TIMEOUT", global = true, default_value = "20s", value_parser = parse_duration)]
    pub(crate) smtp_connect_timeout: std::time::Duration,

    /// Per-command SMTP timeout.
    #[arg(long, env = "TP_SMTP_COMMAND_TIMEOUT", global = true, default_value = "60s", value_parser = parse_duration)]
    pub(crate) smtp_command_timeout: std::time::Duration,

    // ── Authentication, registration, sessions ──────────────────────────────
    /// Block public self-signup. Default-closed; invitations are unaffected.
    #[arg(long, env = "TP_DISABLE_REGISTRATION", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) disable_registration: bool,

    /// Allow establishing a session with a password.
    #[arg(long, env = "TP_ALLOW_PASSWORD_LOGIN", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) allow_password_login: bool,

    /// Require a click-through before first login.
    #[arg(long, env = "TP_REQUIRE_EMAIL_VERIFICATION", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) require_email_verification: bool,

    /// Minimum password length. Length is the only composition rule.
    #[arg(
        long,
        env = "TP_PASSWORD_MIN_LENGTH",
        global = true,
        default_value = "12"
    )]
    pub(crate) password_min_length: usize,

    /// Reject passwords in the bundled, offline breached list. No network call.
    #[arg(long, env = "TP_PASSWORD_BREACH_CHECK", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) password_breach_check: bool,

    /// Session inactivity expiry.
    #[arg(long, env = "TP_SESSION_IDLE_TIMEOUT", global = true, default_value = "7d", value_parser = parse_duration)]
    pub(crate) session_idle_timeout: std::time::Duration,

    /// Session hard expiry, regardless of activity.
    #[arg(long, env = "TP_SESSION_ABSOLUTE_TIMEOUT", global = true, default_value = "30d", value_parser = parse_duration)]
    pub(crate) session_absolute_timeout: std::time::Duration,

    /// Oldest sessions are evicted past this.
    #[arg(
        long,
        env = "TP_SESSION_MAX_PER_USER",
        global = true,
        default_value = "10"
    )]
    pub(crate) session_max_per_user: u32,

    /// Instance-wide TOTP requirement.
    #[arg(long, env = "TP_ENFORCE_2FA", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) enforce_2fa: bool,

    /// Failures per account per window before lockout.
    #[arg(
        long,
        env = "TP_LOGIN_MAX_ATTEMPTS",
        global = true,
        default_value = "10"
    )]
    pub(crate) login_max_attempts: u32,

    /// The window for the above.
    #[arg(long, env = "TP_LOGIN_ATTEMPT_WINDOW", global = true, default_value = "15m", value_parser = parse_duration)]
    pub(crate) login_attempt_window: std::time::Duration,

    /// Initial lockout, doubling on repeat up to 24h.
    #[arg(long, env = "TP_LOGIN_LOCKOUT_DURATION", global = true, default_value = "15m", value_parser = parse_duration)]
    pub(crate) login_lockout_duration: std::time::Duration,

    /// Guards `/setup`. Auto-generated on first boot when not supplied.
    #[arg(long, env = "TP_BOOTSTRAP_TOKEN", global = true)]
    pub(crate) bootstrap_token: Option<SecretString>,

    /// Shared secret between the app and the optional TLS proxy.
    #[arg(long, env = "TP_INTERNAL_TOKEN", global = true)]
    pub(crate) internal_token: Option<SecretString>,

    // ── Single sign-on ──────────────────────────────────────────────────────
    /// OIDC discovery base. Its presence enables single sign-on.
    #[arg(long, env = "TP_OIDC_ISSUER_URL", global = true)]
    pub(crate) oidc_issuer_url: Option<String>,

    /// OIDC client id.
    #[arg(long, env = "TP_OIDC_CLIENT_ID", global = true)]
    pub(crate) oidc_client_id: Option<String>,

    /// OIDC client secret. Omit for a public client using PKCE.
    #[arg(long, env = "TP_OIDC_CLIENT_SECRET", global = true)]
    pub(crate) oidc_client_secret: Option<SecretString>,

    /// OIDC scopes.
    #[arg(
        long,
        env = "TP_OIDC_SCOPES",
        global = true,
        default_value = "openid profile email"
    )]
    pub(crate) oidc_scopes: String,

    /// Label on the single sign-on button.
    #[arg(
        long,
        env = "TP_OIDC_DISPLAY_NAME",
        global = true,
        default_value = "Single sign-on"
    )]
    pub(crate) oidc_display_name: String,

    /// Create a user on first successful SSO login.
    #[arg(long, env = "TP_OIDC_AUTO_PROVISION", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) oidc_auto_provision: bool,

    /// Restrict auto-provisioning to these email domains.
    #[arg(
        long,
        env = "TP_OIDC_ALLOWED_EMAIL_DOMAINS",
        global = true,
        value_delimiter = ','
    )]
    pub(crate) oidc_allowed_email_domains: Vec<String>,

    /// Groups claim values mapped to workspace admin.
    #[arg(
        long,
        env = "TP_OIDC_ADMIN_GROUPS",
        global = true,
        value_delimiter = ','
    )]
    pub(crate) oidc_admin_groups: Vec<String>,

    /// Appended to the public URL to form the OIDC redirect URI.
    #[arg(
        long,
        env = "TP_OIDC_REDIRECT_PATH",
        global = true,
        default_value = "/auth/oidc/callback"
    )]
    pub(crate) oidc_redirect_path: String,

    // ── Mailbox provider OAuth ──────────────────────────────────────────────
    /// The operator's own Google OAuth client id.
    #[arg(long, env = "TP_GOOGLE_CLIENT_ID", global = true)]
    pub(crate) google_client_id: Option<String>,

    /// The operator's own Google OAuth client secret.
    #[arg(long, env = "TP_GOOGLE_CLIENT_SECRET", global = true)]
    pub(crate) google_client_secret: Option<SecretString>,

    /// Also allow the Google app for user login, not just mailbox connection.
    #[arg(long, env = "TP_GOOGLE_LOGIN_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) google_login_enabled: bool,

    /// The operator's own Microsoft OAuth client id.
    #[arg(long, env = "TP_MICROSOFT_CLIENT_ID", global = true)]
    pub(crate) microsoft_client_id: Option<String>,

    /// The operator's own Microsoft OAuth client secret.
    #[arg(long, env = "TP_MICROSOFT_CLIENT_SECRET", global = true)]
    pub(crate) microsoft_client_secret: Option<SecretString>,

    /// `common`, `organizations`, or a tenant GUID.
    #[arg(
        long,
        env = "TP_MICROSOFT_TENANT",
        global = true,
        default_value = "common"
    )]
    pub(crate) microsoft_tenant: String,

    /// Also allow the Microsoft app for user login.
    #[arg(long, env = "TP_MICROSOFT_LOGIN_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) microsoft_login_enabled: bool,

    /// Redirect path template; `{provider}` is substituted.
    #[arg(
        long,
        env = "TP_OAUTH_REDIRECT_PATH",
        global = true,
        default_value = "/oauth/{provider}/callback"
    )]
    pub(crate) oauth_redirect_path: String,

    // ── Transactional email ─────────────────────────────────────────────────
    /// One-line SMTP URL. Takes precedence over the discrete settings.
    #[arg(long, env = "TP_SMTP_URL", global = true)]
    pub(crate) smtp_url: Option<SecretString>,

    /// SMTP host, discrete form.
    #[arg(long, env = "TP_SMTP_HOST", global = true)]
    pub(crate) smtp_host: Option<String>,

    /// SMTP port.
    #[arg(long, env = "TP_SMTP_PORT", global = true, default_value = "587")]
    pub(crate) smtp_port: u16,

    /// SMTP username.
    #[arg(long, env = "TP_SMTP_USERNAME", global = true)]
    pub(crate) smtp_username: Option<String>,

    /// SMTP password.
    #[arg(long, env = "TP_SMTP_PASSWORD", global = true)]
    pub(crate) smtp_password: Option<SecretString>,

    /// `implicit`, `starttls` or `none`.
    #[arg(long, env = "TP_SMTP_TLS", global = true, default_value = "starttls")]
    pub(crate) smtp_tls: String,

    /// From address for the instance's own mail. Required whenever SMTP is set.
    #[arg(long, env = "TP_MAIL_FROM", global = true)]
    pub(crate) mail_from: Option<String>,

    /// Display name on the instance's own mail.
    #[arg(long, env = "TP_MAIL_FROM_NAME", global = true)]
    pub(crate) mail_from_name: Option<String>,

    /// Reply-To on the instance's own mail.
    #[arg(long, env = "TP_MAIL_REPLY_TO", global = true)]
    pub(crate) mail_reply_to: Option<String>,

    // ── Egress and DNS ──────────────────────────────────────────────────────
    /// Blanket permission to reach private, loopback and link-local ranges.
    #[arg(long, env = "TP_EGRESS_ALLOW_PRIVATE", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) egress_allow_private: bool,

    /// Exactly the internal ranges that must be reachable. The recommended control.
    #[arg(
        long,
        env = "TP_EGRESS_ALLOW_CIDRS",
        global = true,
        value_delimiter = ','
    )]
    pub(crate) egress_allow_cidrs: Vec<String>,

    /// Additional public ranges to refuse.
    #[arg(
        long,
        env = "TP_EGRESS_DENY_CIDRS",
        global = true,
        value_delimiter = ','
    )]
    pub(crate) egress_deny_cidrs: Vec<String>,

    /// Ports a user-supplied mailbox host may use.
    #[arg(
        long,
        env = "TP_EGRESS_ALLOW_PORTS_MAIL",
        global = true,
        default_value = "25,465,587,993,143,2525",
        value_delimiter = ','
    )]
    pub(crate) egress_allow_ports_mail: Vec<u16>,

    /// Redirect hops on outbound HTTP. Every hop is re-validated.
    #[arg(
        long,
        env = "TP_EGRESS_MAX_REDIRECTS",
        global = true,
        default_value = "3"
    )]
    pub(crate) egress_max_redirects: u8,

    /// Response cap for webhook, enrichment and image fetches.
    #[arg(long, env = "TP_EGRESS_MAX_RESPONSE_BYTES", global = true, default_value = "10mb", value_parser = parse_size)]
    pub(crate) egress_max_response_bytes: u64,

    /// Per-request timeout for outbound HTTP.
    #[arg(long, env = "TP_EGRESS_TIMEOUT", global = true, default_value = "15s", value_parser = parse_duration)]
    pub(crate) egress_timeout: std::time::Duration,

    /// Route outbound HTTP through a proxy. Mail is unaffected.
    #[arg(long, env = "TP_OUTBOUND_PROXY_URL", global = true)]
    pub(crate) outbound_proxy_url: Option<String>,

    /// Refuse every outbound connection except the ones configured here.
    #[arg(long, env = "TP_OFFLINE_MODE", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) offline_mode: bool,

    /// Resolvers for the deliverability checker and for egress resolution.
    #[arg(long, env = "TP_DNS_RESOLVERS", global = true, value_delimiter = ',')]
    pub(crate) dns_resolvers: Vec<String>,

    /// DNS timeout.
    #[arg(long, env = "TP_DNS_TIMEOUT", global = true, default_value = "5s", value_parser = parse_duration)]
    pub(crate) dns_timeout: std::time::Duration,

    /// Additional trusted roots for outbound TLS. Adds to the system store.
    #[arg(long, env = "TP_EXTRA_CA_BUNDLE", global = true)]
    pub(crate) extra_ca_bundle: Option<PathBuf>,

    // ── Billing ─────────────────────────────────────────────────────────────
    /// Master switch. Off means no Stripe code path is reachable at all.
    #[arg(long, env = "TP_BILLING_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) billing_enabled: bool,

    /// Stripe secret key.
    #[arg(long, env = "STRIPE_SECRET_KEY", global = true)]
    pub(crate) stripe_secret_key: Option<SecretString>,

    /// Stripe publishable key. The only Stripe value exposed to the browser.
    #[arg(long, env = "STRIPE_PUBLISHABLE_KEY", global = true)]
    pub(crate) stripe_publishable_key: Option<String>,

    /// Stripe webhook signing secret.
    #[arg(long, env = "STRIPE_WEBHOOK_SECRET", global = true)]
    pub(crate) stripe_webhook_secret: Option<SecretString>,

    /// Plan catalogue file. A file, not env vars, because it is a table.
    #[arg(long, env = "TP_BILLING_PLANS_PATH", global = true)]
    pub(crate) billing_plans_path: Option<PathBuf>,

    /// Show the Stripe customer portal link.
    #[arg(long, env = "TP_BILLING_PORTAL_ENABLED", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) billing_portal_enabled: bool,

    /// Trial length in days.
    #[arg(
        long,
        env = "TP_BILLING_TRIAL_DAYS",
        global = true,
        default_value = "0"
    )]
    pub(crate) billing_trial_days: u32,

    /// How long past a failed payment before entitlements are reduced.
    #[arg(long, env = "TP_BILLING_GRACE_PERIOD", global = true, default_value = "7d", value_parser = parse_duration)]
    pub(crate) billing_grace_period: std::time::Duration,

    // ── AI ──────────────────────────────────────────────────────────────────
    /// Use `openrouter` for reply labels and drafts. The default is `none`.
    #[arg(long, env = "TP_LLM_PROVIDER", global = true, default_value = "none")]
    pub(crate) llm_provider: String,

    /// Base URL. Required for `openai_compatible` and `ollama`.
    #[arg(long, env = "TP_LLM_BASE_URL", global = true)]
    pub(crate) llm_base_url: Option<String>,

    /// Instance-wide model API key.
    #[arg(long, env = "TP_LLM_API_KEY", global = true)]
    pub(crate) llm_api_key: Option<SecretString>,

    /// Model name.
    #[arg(long, env = "TP_LLM_MODEL", global = true)]
    pub(crate) llm_model: Option<String>,

    /// Model request timeout.
    #[arg(long, env = "TP_LLM_TIMEOUT", global = true, default_value = "60s", value_parser = parse_duration)]
    pub(crate) llm_timeout: std::time::Duration,

    /// Spend guardrail for the operator's own key. Zero is unlimited.
    #[arg(
        long,
        env = "TP_LLM_MAX_MONTHLY_CALLS",
        global = true,
        default_value = "0"
    )]
    pub(crate) llm_max_monthly_calls: u64,

    /// Whether workspaces may store their own provider keys.
    #[arg(long, env = "TP_ALLOW_WORKSPACE_PROVIDER_KEYS", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) allow_workspace_provider_keys: bool,

    // ── Storage ─────────────────────────────────────────────────────────────
    /// `local` or `s3`. `local` is fully supported and is the default.
    #[arg(
        long,
        env = "TP_STORAGE_PROVIDER",
        global = true,
        default_value = "local"
    )]
    pub(crate) storage_provider: String,

    /// Where local storage lives. Defaults under the data directory.
    #[arg(long, env = "TP_STORAGE_PATH", global = true)]
    pub(crate) storage_path: Option<PathBuf>,

    /// S3-compatible endpoint.
    #[arg(long, env = "TP_S3_ENDPOINT", global = true)]
    pub(crate) s3_endpoint: Option<String>,

    /// S3 region.
    #[arg(long, env = "TP_S3_REGION", global = true)]
    pub(crate) s3_region: Option<String>,

    /// S3 bucket.
    #[arg(long, env = "TP_S3_BUCKET", global = true)]
    pub(crate) s3_bucket: Option<String>,

    /// S3 access key id.
    #[arg(long, env = "TP_S3_ACCESS_KEY_ID", global = true)]
    pub(crate) s3_access_key_id: Option<String>,

    /// S3 secret access key.
    #[arg(long, env = "TP_S3_SECRET_ACCESS_KEY", global = true)]
    pub(crate) s3_secret_access_key: Option<SecretString>,

    /// Path-style addressing. Needed by `MinIO` and some R2 setups.
    #[arg(long, env = "TP_S3_FORCE_PATH_STYLE", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) s3_force_path_style: bool,

    /// Per-file ceiling for attachments and imports.
    #[arg(long, env = "TP_MAX_UPLOAD_BYTES", global = true, default_value = "25mb", value_parser = parse_size)]
    pub(crate) max_upload_bytes: u64,

    /// CSV row ceiling, so one import cannot exhaust the disk.
    #[arg(
        long,
        env = "TP_MAX_IMPORT_ROWS",
        global = true,
        default_value = "1000000"
    )]
    pub(crate) max_import_rows: u64,

    // ── Observability ───────────────────────────────────────────────────────
    /// Log filter, in `tracing` syntax. Per-module levels supported.
    #[arg(
        long,
        env = "TP_LOG_LEVEL",
        global = true,
        default_value = "info,sqlx=warn,hyper=warn,tower_http=info,async_imap=warn"
    )]
    pub(crate) log_level: String,

    /// `pretty`, `compact` or `json`.
    #[arg(long, env = "TP_LOG_FORMAT", global = true, default_value = "json")]
    pub(crate) log_format: String,

    /// Serve the Prometheus exposition.
    #[arg(long, env = "TP_METRICS_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) metrics_enabled: bool,

    /// A separate listener from the app port.
    #[arg(
        long,
        env = "TP_METRICS_BIND_ADDR",
        global = true,
        default_value = "127.0.0.1:9090"
    )]
    pub(crate) metrics_bind_addr: SocketAddr,

    /// Require a bearer token on `/metrics`. Mandatory for a non-loopback bind.
    #[arg(long, env = "TP_METRICS_TOKEN", global = true)]
    pub(crate) metrics_token: Option<SecretString>,

    /// Guards the verbose `/readyz?detail=1` output.
    #[arg(long, env = "TP_HEALTH_DETAIL_TOKEN", global = true)]
    pub(crate) health_detail_token: Option<SecretString>,

    /// OTLP endpoint. Unset means no traces leave the process.
    #[arg(long, env = "TP_OTLP_ENDPOINT", global = true)]
    pub(crate) otlp_endpoint: Option<String>,

    /// Service name reported in traces.
    #[arg(
        long,
        env = "TP_OTEL_SERVICE_NAME",
        global = true,
        default_value = "outhey"
    )]
    pub(crate) otel_service_name: String,

    /// Trace sample ratio.
    #[arg(
        long,
        env = "TP_OTEL_SAMPLE_RATIO",
        global = true,
        default_value = "0.05"
    )]
    pub(crate) otel_sample_ratio: f64,

    /// Opt-in error reporting. Unset means no crash data leaves the machine.
    #[arg(long, env = "TP_SENTRY_DSN", global = true)]
    pub(crate) sentry_dsn: Option<SecretString>,

    // ── Feature flags and limits ────────────────────────────────────────────
    /// Cross-origin origins allowed to call this API. Empty is same-origin only.
    #[arg(
        long,
        env = "TP_CORS_ALLOWED_ORIGINS",
        global = true,
        value_delimiter = ','
    )]
    pub(crate) cors_allowed_origins: Vec<String>,

    /// Requests per minute per API key. Zero is unlimited.
    #[arg(long, env = "TP_API_RATE_LIMIT", global = true, default_value = "600")]
    pub(crate) api_rate_limit: u32,

    /// Requests per minute per session. Zero is unlimited.
    #[arg(long, env = "TP_UI_RATE_LIMIT", global = true, default_value = "1200")]
    pub(crate) ui_rate_limit: u32,

    /// Requests per minute per IP for unauthenticated routes.
    #[arg(long, env = "TP_ANON_RATE_LIMIT", global = true, default_value = "120")]
    pub(crate) anon_rate_limit: u32,

    /// Instance-wide open and click tracking. Off by default.
    #[arg(long, env = "TP_TRACKING_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) tracking_enabled: bool,

    /// App-managed certificates for tracking domains.
    #[arg(long, env = "TP_ACME_ENABLED", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) acme_enabled: bool,

    /// Contact address for the ACME account. Required by CA policy.
    #[arg(long, env = "TP_ACME_EMAIL", global = true)]
    pub(crate) acme_email: Option<String>,

    /// ACME directory URL. Point at staging while testing.
    #[arg(long, env = "TP_ACME_DIRECTORY_URL", global = true)]
    pub(crate) acme_directory_url: Option<String>,

    /// Account key and certificate cache. Back this up.
    #[arg(long, env = "TP_ACME_CACHE_DIR", global = true)]
    pub(crate) acme_cache_dir: Option<PathBuf>,

    /// Where app-managed ACME terminates TLS.
    #[arg(long, env = "TP_TRACKING_TLS_BIND_ADDR", global = true)]
    pub(crate) tracking_tls_bind_addr: Option<SocketAddr>,

    /// Ceiling on tracking domains. Zero is unlimited.
    #[arg(
        long,
        env = "TP_TRACKING_MAX_DOMAINS",
        global = true,
        default_value = "0"
    )]
    pub(crate) tracking_max_domains: u32,

    /// Read-only shareable campaign-report links.
    #[arg(long, env = "TP_ENABLE_PUBLIC_SHARE_LINKS", global = true, default_value = "true", value_parser = parse_bool)]
    pub(crate) enable_public_share_links: bool,

    /// How long a share link stays valid.
    #[arg(long, env = "TP_SHARE_LINK_TTL", global = true, default_value = "30d", value_parser = parse_duration)]
    pub(crate) share_link_ttl: std::time::Duration,

    /// Local MCP server for agent access. Loopback by default.
    #[arg(long, env = "TP_ENABLE_MCP_SERVER", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) enable_mcp_server: bool,

    /// Where the MCP server binds.
    #[arg(
        long,
        env = "TP_MCP_BIND_ADDR",
        global = true,
        default_value = "127.0.0.1:3001"
    )]
    pub(crate) mcp_bind_addr: SocketAddr,

    /// Default timezone for new workspaces.
    #[arg(
        long,
        env = "TP_DEFAULT_TIMEZONE",
        global = true,
        default_value = "UTC"
    )]
    pub(crate) default_timezone: String,

    /// Ceiling on workspaces. Zero is unlimited.
    #[arg(long, env = "TP_MAX_WORKSPACES", global = true, default_value = "0")]
    pub(crate) max_workspaces: u32,

    /// Capacity guardrail on mailboxes, not a licence. Zero is the default.
    #[arg(long, env = "TP_MAX_MAILBOXES", global = true, default_value = "0")]
    pub(crate) max_mailboxes: u32,

    /// Permit per-mailbox certificate pinning for a self-signed internal server.
    #[arg(long, env = "TP_ALLOW_INSECURE_MAILBOX_TLS", global = true, default_value = "false", value_parser = parse_bool)]
    pub(crate) allow_insecure_mailbox_tls: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[derive(Debug, clap::Parser)]
    struct Harness {
        #[command(flatten)]
        config: ConfigArgs,
    }

    #[test]
    fn every_setting_has_an_environment_variable() {
        // The `.env` reference is generated from these. A field with no `env`
        // would be a setting an operator cannot set from a compose file.
        let command = Harness::command();
        let mut missing = Vec::new();
        for arg in command.get_arguments() {
            if arg.get_id() == "help" || arg.get_id() == "version" {
                continue;
            }
            if arg.get_env().is_none() {
                missing.push(arg.get_id().to_string());
            }
        }
        assert!(missing.is_empty(), "settings with no env var: {missing:?}");
    }

    #[test]
    fn environment_variables_follow_the_naming_rule() {
        // SPEC.md §7.10: everything is TP_*, except DATABASE_* and STRIPE_*.
        let command = Harness::command();
        for arg in command.get_arguments() {
            let Some(env) = arg.get_env().and_then(|value| value.to_str()) else {
                continue;
            };
            assert!(
                env.starts_with("TP_")
                    || env.starts_with("DATABASE_")
                    || env.starts_with("STRIPE_"),
                "`{env}` does not follow the naming rule"
            );
            assert_eq!(env, env.to_uppercase(), "`{env}` is not upper case");
        }
    }

    #[test]
    fn every_setting_has_help_text() {
        let command = Harness::command();
        for arg in command.get_arguments() {
            if arg.get_id() == "help" {
                continue;
            }
            assert!(
                arg.get_help().is_some(),
                "`{}` has no help text, so `--help` and the .env reference cannot describe it",
                arg.get_id()
            );
        }
    }

    #[test]
    fn the_three_required_settings_have_no_default() {
        // A working default for a public URL, a database or an encryption key
        // would be a working default for something that must be a decision.
        let command = Harness::command();
        for id in ["public_url", "encryption_key", "database_url"] {
            let arg = command
                .get_arguments()
                .find(|arg| arg.get_id() == id)
                .unwrap_or_else(|| panic!("{id} is not defined"));
            assert!(
                arg.get_default_values().is_empty(),
                "`{id}` must not have a default"
            );
        }
    }

    #[test]
    fn registration_is_closed_by_default() {
        let command = Harness::command();
        let arg = command
            .get_arguments()
            .find(|arg| arg.get_id() == "disable_registration")
            .expect("defined");
        assert_eq!(
            arg.get_default_values().first().and_then(|v| v.to_str()),
            Some("true"),
            "an instance reachable from the internet must not accept strangers by default"
        );
    }

    #[test]
    fn tracking_is_off_by_default() {
        let command = Harness::command();
        let arg = command
            .get_arguments()
            .find(|arg| arg.get_id() == "tracking_enabled")
            .expect("defined");
        assert_eq!(
            arg.get_default_values().first().and_then(|v| v.to_str()),
            Some("false")
        );
    }

    #[test]
    fn durations_accept_both_forms() {
        assert_eq!(
            parse_duration("30").expect("bare"),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            parse_duration("30s").expect("suffixed"),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            parse_duration("15m").expect("minutes"),
            std::time::Duration::from_mins(15)
        );
        assert_eq!(
            parse_duration("4h").expect("hours"),
            std::time::Duration::from_hours(4)
        );
        assert_eq!(
            parse_duration("7d").expect("days"),
            std::time::Duration::from_hours(168)
        );
        let error = parse_duration("soon").expect_err("not a duration");
        assert!(error.contains("Try 30s"));
    }

    #[test]
    fn sizes_accept_both_forms() {
        assert_eq!(parse_size("1024").expect("bare"), 1024);
        assert_eq!(parse_size("512kb").expect("kb"), 524_288);
        assert_eq!(parse_size("25mb").expect("mb"), 26_214_400);
        assert_eq!(parse_size("1gb").expect("gb"), 1_073_741_824);
        assert_eq!(parse_size("25MB").expect("case insensitive"), 26_214_400);
        assert!(parse_size("big").is_err());
    }

    #[test]
    fn booleans_accept_what_operators_actually_write() {
        for truthy in ["true", "TRUE", "1", "yes", "on", " true "] {
            assert!(parse_bool(truthy).expect("truthy"), "{truthy}");
        }
        for falsy in ["false", "0", "no", "off"] {
            assert!(!parse_bool(falsy).expect("falsy"), "{falsy}");
        }
        assert!(parse_bool("maybe").is_err());
    }

    #[test]
    fn defaults_parse_into_a_usable_configuration() {
        use clap::Parser as _;
        // No environment, no flags: everything falls back to its default and
        // the three required settings are `None`.
        let parsed = Harness::try_parse_from(["outhey"]).expect("defaults are self-consistent");
        assert_eq!(parsed.config.bind_addr.port(), 3000);
        assert_eq!(parsed.config.worker_concurrency, 8);
        assert!(parsed.config.public_url.is_none());
        assert!(parsed.config.disable_registration);
        assert!(!parsed.config.billing_enabled);
        assert_eq!(
            parsed.config.shutdown_timeout,
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            parsed.config.egress_allow_ports_mail,
            vec![25, 465, 587, 993, 143, 2525]
        );
    }
}
