//! The resolved configuration, as data.
//!
//! This is the *value* every layer reads. The clap surface, the TOML overlay,
//! the precedence rules and the validation live in the binary
//! (`backend/src/config/`); what arrives here has already been parsed, checked
//! and defaulted.
//!
//! It lives in `tp-app` rather than in the binary because `tp-api` and
//! `tp-app` both need to read it, and neither may depend on the binary. The
//! alternative — a `trait RuntimeConfig` with seventy getters — would be a
//! worse version of a struct.
//!
//! Every secret-bearing field is a [`SecretString`], so the
//! `#[derive(Debug)]` that the workspace's `missing_debug_implementations`
//! lint requires on every struct cannot print a database password into a log
//! line (design-backend.md §7.5).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use url::Url;

/// Which roles this process runs. `TP_MODE`, or the subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// HTTP, scheduler and workers in one process. The compose default.
    #[default]
    Run,
    /// HTTP only.
    Serve,
    /// Scheduler and workers only.
    Worker,
}

impl RunMode {
    /// The name used in the CLI, in `TP_MODE`, and in `application_name`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Serve => "serve",
            Self::Worker => "worker",
        }
    }

    /// Does this mode serve HTTP?
    #[must_use]
    pub const fn serves_http(self) -> bool {
        matches!(self, Self::Run | Self::Serve)
    }

    /// Does this mode run the scheduler and workers?
    #[must_use]
    pub const fn runs_workers(self) -> bool {
        matches!(self, Self::Run | Self::Worker)
    }
}

impl std::fmt::Display for RunMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How log lines are rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Multi-line, coloured. The default on a TTY.
    Pretty,
    /// One line per event, no colour.
    Compact,
    /// Structured JSON. The default in the container image.
    #[default]
    Json,
}

impl LogFormat {
    /// The name used in `TP_LOG_FORMAT`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Compact => "compact",
            Self::Json => "json",
        }
    }
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One CIDR whose forwarded headers are believed.
///
/// Hand-rolled rather than pulling `ipnet` into this crate: the type needs one
/// operation — "does this address fall inside it" — and getting that operation
/// right matters far more than the twenty lines it costs. Getting it *wrong*
/// makes every rate limit and every audit-log IP attacker-controlled
/// (design-ops-security.md §10.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxy {
    network: IpAddr,
    prefix_len: u8,
}

impl TrustedProxy {
    /// Parse `10.0.0.0/8`, `172.16.0.0/12`, `2001:db8::/32`, or a bare address
    /// (treated as a full-length prefix).
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let network: IpAddr = addr_text
            .trim()
            .parse()
            .map_err(|_| format!("`{addr_text}` is not an IP address"))?;
        let max_prefix = if network.is_ipv4() { 32 } else { 128 };
        let prefix_len = match prefix_text {
            None => max_prefix,
            Some(prefix) => {
                let value: u8 = prefix
                    .trim()
                    .parse()
                    .map_err(|_| format!("`{prefix}` is not a prefix length"))?;
                if value > max_prefix {
                    return Err(format!(
                        "/{value} is longer than the {max_prefix} bits an \
                         {} address has",
                        if network.is_ipv4() { "IPv4" } else { "IPv6" }
                    ));
                }
                value
            }
        };
        Ok(Self {
            network: masked(network, prefix_len),
            prefix_len,
        })
    }

    /// Is `addr` inside this network?
    ///
    /// An IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) is compared as IPv4,
    /// because that is how it arrives from a dual-stack listener and treating
    /// it as an unrelated IPv6 address would silently stop matching an
    /// operator's `10.0.0.0/8`.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = normalise(addr);
        if addr.is_ipv4() != self.network.is_ipv4() {
            return false;
        }
        masked(addr, self.prefix_len) == self.network
    }
}

impl std::fmt::Display for TrustedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

fn normalise(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        IpAddr::V4(_) => addr,
    }
}

fn masked(addr: IpAddr, prefix_len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX
                    .checked_shl(u32::from(32 - prefix_len.min(32)))
                    .unwrap_or(0)
            };
            IpAddr::V4(std::net::Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX
                    .checked_shl(u32::from(128 - prefix_len.min(128)))
                    .unwrap_or(0)
            };
            IpAddr::V6(std::net::Ipv6Addr::from(bits & mask))
        }
    }
}

/// The whole resolved configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// `TP_PUBLIC_URL`. The exact URL people open. **The only URL setting** —
    /// OAuth redirects, invite links, unsubscribe links and the cookie
    /// `Secure` decision are all derived from it.
    pub public_url: Url,
    /// `TP_BIND_ADDR`. Container default `0.0.0.0:3000`; compose publishes it
    /// on `TP_HTTP_PORT` (SPEC.md §7.9).
    pub bind_addr: SocketAddr,
    /// `TP_DATA_DIR`. Writable state outside Postgres.
    pub data_dir: PathBuf,
    /// `TP_MODE`, unless a subcommand overrode it.
    pub mode: RunMode,
    /// `TP_TRUSTED_PROXIES`. **Empty means no proxy headers are trusted.**
    pub trusted_proxies: Vec<TrustedProxy>,
    /// `TP_SHUTDOWN_TIMEOUT`. Must be below the orchestrator's kill timeout.
    pub shutdown_timeout: Duration,

    /// Connection pool and migration settings.
    pub database: tp_db::DatabaseConfig,
    /// Keys, sessions, registration, login limits.
    pub security: SecurityConfig,
    /// Concurrency, poll intervals, leases.
    pub worker: WorkerConfig,
    /// CORS, body limits, rate-limit classes.
    pub http: HttpConfig,
    /// Logs, metrics, traces.
    pub observability: ObservabilityConfig,
    /// The instance's own transactional mail. Never a user's mailbox.
    pub mail: MailConfig,
    /// Stripe. Off and inert by default.
    pub billing: BillingConfig,
    /// Bring-your-own model provider.
    pub llm: LlmConfig,
    /// SSRF policy for every outbound connection.
    pub egress: EgressConfig,
    /// Attachments, imports, exports.
    pub storage: StorageConfig,
    /// Instance-wide switches and capacity guardrails.
    pub features: FeatureConfig,
}

impl AppConfig {
    /// Is the public URL a loopback host?
    ///
    /// Decides whether `/setup` needs a bootstrap token (design-ops-security.md
    /// §6.3) and whether an `http://` public URL is acceptable.
    #[must_use]
    pub fn is_loopback_public_url(&self) -> bool {
        let Some(host) = self.public_url.host_str() else {
            return false;
        };
        matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
            || host.ends_with(".localhost")
            || host.parse::<IpAddr>().is_ok_and(|addr| addr.is_loopback())
    }

    /// Will cookies be sent with `Secure`?
    #[must_use]
    pub fn cookies_are_secure(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    /// The public URL with no trailing slash, for building links.
    #[must_use]
    pub fn public_url_base(&self) -> String {
        self.public_url.as_str().trim_end_matches('/').to_owned()
    }
}

/// Keys, sessions, registration and login limits.
///
/// The booleans are independent instance-wide switches, each with its own
/// environment variable and its own meaning; folding them into a state machine
/// would invent states that do not exist and lose the one-to-one mapping to
/// `TP_*` that makes the configuration reference generatable.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per documented TP_* switch"
)]
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// `TP_ENCRYPTION_KEY`, already validated. Highest version encrypts, all
    /// versions decrypt. Empty only when the process does not need it.
    pub encryption_keys: Vec<EncryptionKey>,
    /// True when the key was generated into `TP_DATA_DIR` rather than supplied.
    /// Drives the recurring banner in the UI.
    pub encryption_key_was_generated: bool,
    /// `TP_DISABLE_REGISTRATION`. Default **true** — default-closed.
    pub disable_registration: bool,
    /// `TP_ALLOW_PASSWORD_LOGIN`.
    pub allow_password_login: bool,
    /// `TP_REQUIRE_EMAIL_VERIFICATION`.
    pub require_email_verification: bool,
    /// `TP_PASSWORD_MIN_LENGTH`. Length is the only composition rule.
    pub password_min_length: usize,
    /// `TP_PASSWORD_BREACH_CHECK`. Bundled, offline list. No network call.
    pub password_breach_check: bool,
    /// `TP_SESSION_IDLE_TIMEOUT`.
    pub session_idle_timeout: Duration,
    /// `TP_SESSION_ABSOLUTE_TIMEOUT`.
    pub session_absolute_timeout: Duration,
    /// `TP_SESSION_MAX_PER_USER`.
    pub session_max_per_user: u32,
    /// `TP_ENFORCE_2FA`.
    pub enforce_2fa: bool,
    /// `TP_LOGIN_MAX_ATTEMPTS`.
    pub login_max_attempts: u32,
    /// `TP_LOGIN_ATTEMPT_WINDOW`.
    pub login_attempt_window: Duration,
    /// `TP_LOGIN_LOCKOUT_DURATION`. Doubles on repeat, up to 24 h.
    pub login_lockout_duration: Duration,
    /// `TP_BOOTSTRAP_TOKEN`, when the operator supplied one.
    pub bootstrap_token: Option<SecretString>,
    /// `TP_INTERNAL_TOKEN`. Shared with the optional TLS proxy.
    pub internal_token: Option<SecretString>,
    /// OIDC, when `TP_OIDC_ISSUER_URL` is set.
    pub oidc: Option<OidcConfig>,
    /// The operator's own Google/Microsoft OAuth apps.
    pub oauth: OAuthConfig,
}

/// One version of the master key.
///
/// The format is `v<N>:<base64>`; several may be present during rotation, and
/// the highest version encrypts while every version decrypts.
#[derive(Clone)]
pub struct EncryptionKey {
    /// The `N` in `v<N>:`.
    pub version: u32,
    /// 32 bytes of key material.
    pub material: SecretString,
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the material, not even redacted-with-a-length: the version is
        // the only part that is safe and the only part worth logging.
        write!(f, "EncryptionKey {{ version: {} }}", self.version)
    }
}

/// Single sign-on. Present only when `TP_OIDC_ISSUER_URL` is set.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Exact issuer identifier. URL normalization can add a trailing slash.
    pub issuer_url: String,
    /// Client id.
    pub client_id: String,
    /// Client secret. Absent for a public client using PKCE.
    pub client_secret: Option<SecretString>,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// Button label.
    pub display_name: String,
    /// Create a user on first successful login.
    pub auto_provision: bool,
    /// Restricts auto-provisioning. Strongly recommended when it is on.
    pub allowed_email_domains: Vec<String>,
    /// Group claim values mapped to workspace admin.
    pub admin_groups: Vec<String>,
    /// Appended to `TP_PUBLIC_URL` to form the redirect URI.
    pub redirect_path: String,
}

/// The operator's own mailbox-provider OAuth applications.
///
/// The product ships no client credentials of its own and cannot: an OAuth
/// client in an open-source binary is a published secret.
#[derive(Debug, Clone, Default)]
pub struct OAuthConfig {
    /// `TP_GOOGLE_CLIENT_ID`.
    pub google_client_id: Option<String>,
    /// `TP_GOOGLE_CLIENT_SECRET`.
    pub google_client_secret: Option<SecretString>,
    /// Also allow the Google app for user login, not just mailbox connection.
    pub google_login_enabled: bool,
    /// `TP_MICROSOFT_CLIENT_ID`.
    pub microsoft_client_id: Option<String>,
    /// `TP_MICROSOFT_CLIENT_SECRET`.
    pub microsoft_client_secret: Option<SecretString>,
    /// `common`, `organizations`, or a tenant GUID.
    pub microsoft_tenant: String,
    /// Also allow the Microsoft app for user login.
    pub microsoft_login_enabled: bool,
    /// Template for the redirect path; `{provider}` is substituted.
    pub redirect_path: String,
}

impl OAuthConfig {
    /// Is the Google mailbox-connection path available?
    #[must_use]
    pub fn google_configured(&self) -> bool {
        self.google_client_id.is_some() && self.google_client_secret.is_some()
    }

    /// Is the Microsoft mailbox-connection path available?
    #[must_use]
    pub fn microsoft_configured(&self) -> bool {
        self.microsoft_client_id.is_some() && self.microsoft_client_secret.is_some()
    }
}

/// Workers, scheduler and mailbox connections.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// `TP_WORKER_CONCURRENCY`. Sending is network-bound, so this may exceed
    /// the core count.
    pub concurrency: u32,
    /// `TP_WORKER_POLL_INTERVAL`. The safety net for a missed `NOTIFY`; the
    /// correctness path, not an optimisation.
    pub poll_interval: Duration,
    /// `TP_JOB_LEASE_DURATION`. Longer than the slowest SMTP timeout.
    pub lease_duration: Duration,
    /// `TP_JOB_MAX_ATTEMPTS` before dead-lettering.
    pub max_attempts: u32,
    /// `TP_SCHEDULER_ENABLED`. The scheduler is idempotent and lock-guarded,
    /// so this rarely needs changing.
    pub scheduler_enabled: bool,
    /// `TP_IMAP_IDLE_ENABLED`.
    pub imap_idle_enabled: bool,
    /// `TP_IMAP_IDLE_MAX_CONNECTIONS`. Beyond it, mailboxes round-robin
    /// through polling — shown in the UI as "polled every 2 min", not hidden.
    pub imap_idle_max_connections: u32,
    /// `TP_IMAP_POLL_INTERVAL` for mailboxes not on IDLE.
    pub imap_poll_interval: Duration,
    /// `TP_SMTP_CONNECT_TIMEOUT`.
    pub smtp_connect_timeout: Duration,
    /// `TP_SMTP_COMMAND_TIMEOUT`.
    pub smtp_command_timeout: Duration,
}

/// The HTTP edge.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// `TP_CORS_ALLOWED_ORIGINS`. Empty means same-origin only. Never `*` for
    /// cookie-authenticated routes (SPEC.md §7.10, design-api.md §1.12).
    pub cors_allowed_origins: Vec<String>,
    /// Default request-body ceiling. 1 MiB (design-api.md §1.2).
    pub max_body_bytes: usize,
    /// `TP_MAX_UPLOAD_BYTES`, for the multipart routes only.
    pub max_upload_bytes: usize,
    /// Global request timeout. Long endpoints opt out individually.
    pub request_timeout: Duration,
    /// Rate-limit class defaults (SPEC.md §7.23).
    pub rate_limits: RateLimitConfig,
}

/// Rate-limit numbers. The class taxonomy and headers are binding; these
/// numbers are `[PRODUCT]` guesses to be re-derived from measured p99s.
/// Zero means unlimited.
///
/// The shared `_per_minute` suffix is the unit, and dropping it would leave
/// three fields whose unit a reader has to go and look up.
#[expect(clippy::struct_field_names, reason = "the suffix is the unit")]
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// `TP_API_RATE_LIMIT`. Requests per minute per API key.
    pub api_per_minute: u32,
    /// `TP_UI_RATE_LIMIT`. Requests per minute per session.
    pub ui_per_minute: u32,
    /// `TP_ANON_RATE_LIMIT`. Requests per minute per IP, unauthenticated.
    pub anon_per_minute: u32,
}

/// Logs, metrics and traces. Nothing leaves the machine by default.
#[derive(Debug, Clone)]
pub struct ObservabilityConfig {
    /// `TP_LOG_LEVEL`, in `tracing` filter syntax.
    pub log_level: String,
    /// `TP_LOG_FORMAT`.
    pub log_format: LogFormat,
    /// `TP_METRICS_ENABLED`.
    pub metrics_enabled: bool,
    /// `TP_METRICS_BIND_ADDR`. A **separate** listener from the app port.
    pub metrics_bind_addr: Option<SocketAddr>,
    /// `TP_METRICS_TOKEN`. Required when the metrics bind is not loopback.
    pub metrics_token: Option<SecretString>,
    /// `TP_HEALTH_DETAIL_TOKEN`. Guards the verbose `/readyz?detail=1`.
    pub health_detail_token: Option<SecretString>,
    /// `TP_OTLP_ENDPOINT`. Unset means no traces leave the process.
    pub otlp_endpoint: Option<Url>,
    /// `TP_OTEL_SERVICE_NAME`.
    pub otel_service_name: String,
    /// `TP_OTEL_SAMPLE_RATIO`.
    pub otel_sample_ratio: f64,
    /// `TP_SENTRY_DSN`. Opt-in, off by default.
    pub sentry_dsn: Option<SecretString>,
}

/// The instance's own transactional mail — invitations, resets, alerts.
///
/// **Never** sent through a user's connected sending mailbox: that would
/// pollute a mailbox whose reputation the product exists to protect.
#[derive(Debug, Clone, Default)]
pub struct MailConfig {
    /// `TP_SMTP_HOST`, or the host in `TP_SMTP_URL`. The loader takes the
    /// one-line form apart, so the fields below always hold the relay.
    pub smtp_host: Option<String>,
    /// `TP_SMTP_PORT`.
    pub smtp_port: u16,
    /// `TP_SMTP_USERNAME`.
    pub smtp_username: Option<String>,
    /// `TP_SMTP_PASSWORD`.
    pub smtp_password: Option<SecretString>,
    /// `TP_SMTP_TLS`: `implicit`, `starttls` or `none`.
    pub smtp_tls: String,
    /// `TP_MAIL_FROM`. Required whenever SMTP is configured.
    pub from_address: Option<String>,
    /// `TP_MAIL_FROM_NAME`.
    pub from_name: Option<String>,
    /// `TP_MAIL_REPLY_TO`.
    pub reply_to: Option<String>,
}

impl MailConfig {
    /// Can the instance send its own mail?
    ///
    /// When false the product still works completely: invite URLs are shown to
    /// copy, and password resets are issued from the CLI. That is a design
    /// decision, not a degraded mode (design-ops-security.md §5.7).
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.smtp_host.is_some() && self.from_address.is_some()
    }
}

/// Stripe. Compile-linked, runtime-inert (design-backend.md §5.6).
#[derive(Debug, Clone)]
pub struct BillingConfig {
    /// `TP_BILLING_ENABLED`. Off means no Stripe client is constructed, no
    /// billing route is mounted, and every entitlement is unlimited.
    pub enabled: bool,
    /// `STRIPE_SECRET_KEY`.
    pub stripe_secret_key: Option<SecretString>,
    /// `STRIPE_WEBHOOK_SECRET`.
    pub stripe_webhook_secret: Option<SecretString>,
    /// Where Stripe answers. Only a test changes it.
    pub stripe_api_base: String,
    /// The server that takes crypto payments, when there is one.
    pub turmite: Option<TurmiteConfig>,
    /// `TP_BILLING_GRACE_PERIOD` after a failed payment.
    pub grace_period: Duration,
}

impl Default for BillingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stripe_secret_key: None,
            stripe_webhook_secret: None,
            stripe_api_base: "https://api.stripe.com".to_owned(),
            turmite: None,
            grace_period: Duration::from_hours(168),
        }
    }
}

/// A Turmite server, which takes crypto payments.
#[derive(Debug, Clone)]
pub struct TurmiteConfig {
    /// `TURMITE_URL`.
    pub url: Url,
    /// `TURMITE_API_KEY`.
    pub api_key: SecretString,
}

/// Bring-your-own model provider. Nothing is sent to a vendor the operator did
/// not configure.
#[derive(Debug, Clone, Default)]
pub struct LlmConfig {
    /// `TP_LLM_PROVIDER`: `none`, `openrouter`, `anthropic`, `openai`, `openai_compatible`,
    /// `ollama`. `none` renders AI features as "not configured", never as an
    /// error.
    pub provider: String,
    /// `TP_LLM_BASE_URL`. Required for `openai_compatible` and `ollama`.
    pub base_url: Option<Url>,
    /// `TP_LLM_API_KEY`.
    pub api_key: Option<SecretString>,
    /// `TP_LLM_MODEL`.
    pub model: Option<String>,
    /// `TP_LLM_TIMEOUT`.
    pub timeout: Duration,
    /// `TP_LLM_MAX_MONTHLY_CALLS`. Zero is unlimited.
    pub max_monthly_calls: u64,
    /// `TP_ALLOW_WORKSPACE_PROVIDER_KEYS`.
    pub allow_workspace_provider_keys: bool,
}

impl LlmConfig {
    /// Is any model provider configured?
    #[must_use]
    pub fn is_configured(&self) -> bool {
        if self.provider == "openrouter" {
            return crate::services::ai::replies::ready(
                self.base_url.as_ref().map(Url::as_str),
                self.model.as_deref(),
                self.api_key
                    .as_ref()
                    .is_some_and(|key| !key.expose_secret().trim().is_empty()),
            );
        }
        self.provider != "none" && !self.provider.is_empty()
    }
}

/// SSRF policy. Every outbound connection passes through it.
#[derive(Debug, Clone)]
pub struct EgressConfig {
    /// `TP_EGRESS_ALLOW_PRIVATE`. Blanket permission. Last resort.
    pub allow_private: bool,
    /// `TP_EGRESS_ALLOW_CIDRS`. The recommended control: exactly the internal
    /// hosts that must be reachable.
    pub allow_cidrs: Vec<TrustedProxy>,
    /// `TP_EGRESS_DENY_CIDRS`, on top of the built-in reserved denylist.
    pub deny_cidrs: Vec<TrustedProxy>,
    /// `TP_EGRESS_ALLOW_PORTS_MAIL`. Narrowing this stops the mailbox
    /// connector being used as a port scanner.
    pub allow_ports_mail: Vec<u16>,
    /// `TP_EGRESS_MAX_REDIRECTS`. Every hop is re-validated.
    pub max_redirects: u8,
    /// `TP_EGRESS_MAX_RESPONSE_BYTES`.
    pub max_response_bytes: u64,
    /// `TP_EGRESS_TIMEOUT`.
    pub timeout: Duration,
    /// `TP_OUTBOUND_PROXY_URL`. Mail connections are unaffected.
    pub outbound_proxy_url: Option<Url>,
    /// `TP_OFFLINE_MODE`. The auditable form of "no phone-home".
    pub offline_mode: bool,
    /// `TP_DNS_RESOLVERS`. A captive resolver produces wrong SPF/DKIM/DMARC
    /// verdicts, which is why this is configurable at all.
    pub dns_resolvers: Vec<SocketAddr>,
    /// `TP_DNS_TIMEOUT`.
    pub dns_timeout: Duration,
    /// `TP_EXTRA_CA_BUNDLE`. Adds to the system store; never replaces it.
    pub extra_ca_bundle: Option<PathBuf>,
}

/// Attachments, imports, exports.
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// `TP_STORAGE_PROVIDER`: `local` or `s3`. `local` is fully supported; no
    /// object store is required.
    pub provider: String,
    /// `TP_STORAGE_PATH`.
    pub path: PathBuf,
    /// `TP_S3_ENDPOINT`. Any S3-compatible service.
    pub s3_endpoint: Option<Url>,
    /// `TP_S3_REGION`.
    pub s3_region: Option<String>,
    /// `TP_S3_BUCKET`.
    pub s3_bucket: Option<String>,
    /// `TP_S3_ACCESS_KEY_ID`.
    pub s3_access_key_id: Option<String>,
    /// `TP_S3_SECRET_ACCESS_KEY`.
    pub s3_secret_access_key: Option<SecretString>,
    /// `TP_S3_FORCE_PATH_STYLE`. Needed by `MinIO` and some R2 setups.
    pub s3_force_path_style: bool,
    /// `TP_MAX_IMPORT_ROWS`.
    pub max_import_rows: u64,
}

/// Instance-wide switches and capacity guardrails.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per documented TP_* switch"
)]
#[derive(Debug, Clone)]
pub struct FeatureConfig {
    /// `TP_TRACKING_ENABLED`. **Off by default**: open rates are unreliable in
    /// both directions and a pixel is a deliverability cost
    /// (research-deliverability.md §8).
    pub tracking_enabled: bool,
    /// `TP_ACME_ENABLED`. Only when the app is the TLS edge.
    pub acme_enabled: bool,
    /// `TP_ACME_EMAIL`. Required by CA policy when ACME is on.
    pub acme_email: Option<String>,
    /// `TP_ACME_DIRECTORY_URL`. Point at staging while testing.
    pub acme_directory_url: Option<Url>,
    /// `TP_ACME_CACHE_DIR`. Back this up.
    pub acme_cache_dir: Option<PathBuf>,
    /// `TP_TRACKING_TLS_BIND_ADDR`.
    pub tracking_tls_bind_addr: Option<SocketAddr>,
    /// `TP_TRACKING_MAX_DOMAINS`. Zero is unlimited.
    pub tracking_max_domains: u32,
    /// `TP_ENABLE_PUBLIC_SHARE_LINKS`.
    pub public_share_links: bool,
    /// `TP_SHARE_LINK_TTL`.
    pub share_link_ttl: Duration,
    /// `TP_ENABLE_MCP_SERVER`. Loopback by default, API key required.
    pub mcp_enabled: bool,
    /// `TP_MCP_BIND_ADDR`.
    pub mcp_bind_addr: Option<SocketAddr>,
    /// `TP_DEFAULT_TIMEZONE` for new workspaces.
    pub default_timezone: String,
    /// `TP_MAX_WORKSPACES`. Zero is unlimited.
    pub max_workspaces: u32,
    /// `TP_MAX_MAILBOXES`. A capacity guardrail, not a licence. Zero is the
    /// default and stays the default.
    pub max_mailboxes: u32,
    /// `TP_ALLOW_INSECURE_MAILBOX_TLS`. Permits per-mailbox certificate
    /// pinning for a self-signed internal server; never disables verification
    /// wholesale.
    pub allow_insecure_mailbox_tls: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// Test scaffolding
// ─────────────────────────────────────────────────────────────────────────────

impl AppConfig {
    /// A complete configuration pointing at localhost, for tests.
    ///
    /// **This is not the production default set.** The clap layer in
    /// `backend/src/config/` is the single authority for what each `TP_*`
    /// variable defaults to, and the test that pins those values reads it, not
    /// this. What this constructor is for is the many tests that need *a*
    /// valid `AppConfig` and do not care about any particular field — the HTTP
    /// edge tests, mostly, which would otherwise each spell out seventy fields.
    ///
    /// The database URL points at a host that does not resolve, on purpose:
    /// combined with `tp_db::connect_lazy` it gives a real `PgPool` that has
    /// never connected, so a test that accidentally touches the database fails
    /// loudly instead of silently passing against nothing.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one line per field; splitting it would only hide the list"
    )]
    pub fn for_tests() -> Self {
        Self {
            public_url: Url::parse("http://localhost:4020").unwrap_or_else(|_| {
                // A parse failure on this literal is impossible; fall back to a
                // second literal rather than panicking in a constructor the
                // whole test suite depends on.
                Url::parse("http://localhost").unwrap_or_else(|_| {
                    Url::parse("http://l").unwrap_or_else(|_| unreachable_url())
                })
            }),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: PathBuf::from("/tmp/outhey-test"),
            mode: RunMode::Run,
            trusted_proxies: Vec::new(),
            shutdown_timeout: Duration::from_secs(30),
            database: tp_db::DatabaseConfig {
                url: SecretString::from("postgres://outhey:test@127.0.0.1:1/outhey"),
                migration_url: None,
                max_connections: Some(2),
                min_connections: 0,
                acquire_timeout: Duration::from_millis(50),
                statement_timeout: Duration::from_secs(30),
                statement_cache: 100,
                connect_timeout: Duration::from_millis(50),
                ssl_root_cert: None,
                worker_concurrency: 1,
                http_pool: Some(1),
                auto_migrate: false,
            },
            security: SecurityConfig {
                encryption_keys: vec![EncryptionKey {
                    version: 1,
                    material: SecretString::from("0123456789abcdef0123456789abcdef"),
                }],
                encryption_key_was_generated: false,
                disable_registration: true,
                allow_password_login: true,
                require_email_verification: false,
                password_min_length: 12,
                password_breach_check: true,
                session_idle_timeout: Duration::from_hours(168),
                session_absolute_timeout: Duration::from_hours(720),
                session_max_per_user: 10,
                enforce_2fa: false,
                login_max_attempts: 10,
                login_attempt_window: Duration::from_mins(15),
                login_lockout_duration: Duration::from_mins(15),
                bootstrap_token: None,
                internal_token: None,
                oidc: None,
                oauth: OAuthConfig {
                    microsoft_tenant: "common".to_owned(),
                    redirect_path: "/oauth/{provider}/callback".to_owned(),
                    ..OAuthConfig::default()
                },
            },
            worker: WorkerConfig {
                concurrency: 1,
                poll_interval: Duration::from_secs(2),
                lease_duration: Duration::from_mins(5),
                max_attempts: 5,
                scheduler_enabled: true,
                imap_idle_enabled: true,
                imap_idle_max_connections: 250,
                imap_poll_interval: Duration::from_mins(2),
                smtp_connect_timeout: Duration::from_secs(20),
                smtp_command_timeout: Duration::from_mins(1),
            },
            http: HttpConfig {
                cors_allowed_origins: Vec::new(),
                max_body_bytes: 1024 * 1024,
                max_upload_bytes: 25 * 1024 * 1024,
                request_timeout: Duration::from_secs(30),
                rate_limits: RateLimitConfig {
                    api_per_minute: 600,
                    ui_per_minute: 1200,
                    anon_per_minute: 120,
                },
            },
            observability: ObservabilityConfig {
                log_level: "info".to_owned(),
                log_format: LogFormat::Compact,
                metrics_enabled: false,
                metrics_bind_addr: None,
                metrics_token: None,
                health_detail_token: None,
                otlp_endpoint: None,
                otel_service_name: "outhey".to_owned(),
                otel_sample_ratio: 0.05,
                sentry_dsn: None,
            },
            mail: MailConfig {
                smtp_port: 587,
                smtp_tls: "starttls".to_owned(),
                ..MailConfig::default()
            },
            billing: BillingConfig::default(),
            llm: LlmConfig {
                provider: "none".to_owned(),
                timeout: Duration::from_mins(1),
                allow_workspace_provider_keys: true,
                ..LlmConfig::default()
            },
            egress: EgressConfig {
                allow_private: false,
                allow_cidrs: Vec::new(),
                deny_cidrs: Vec::new(),
                allow_ports_mail: vec![25, 465, 587, 993, 143, 2525],
                max_redirects: 3,
                max_response_bytes: 10 * 1024 * 1024,
                timeout: Duration::from_secs(15),
                outbound_proxy_url: None,
                offline_mode: false,
                dns_resolvers: Vec::new(),
                dns_timeout: Duration::from_secs(5),
                extra_ca_bundle: None,
            },
            storage: StorageConfig {
                provider: "local".to_owned(),
                path: PathBuf::from("/tmp/outhey-test/storage"),
                s3_endpoint: None,
                s3_region: None,
                s3_bucket: None,
                s3_access_key_id: None,
                s3_secret_access_key: None,
                s3_force_path_style: false,
                max_import_rows: 1_000_000,
            },
            features: FeatureConfig {
                tracking_enabled: false,
                acme_enabled: false,
                acme_email: None,
                acme_directory_url: None,
                acme_cache_dir: None,
                tracking_tls_bind_addr: None,
                tracking_max_domains: 0,
                public_share_links: true,
                share_link_ttl: Duration::from_hours(720),
                mcp_enabled: false,
                mcp_bind_addr: None,
                default_timezone: "UTC".to_owned(),
                max_workspaces: 0,
                max_mailboxes: 0,
                allow_insecure_mailbox_tls: false,
            },
        }
    }
}

/// Unreachable: `http://l` is a valid URL. Written as a diverging helper rather
/// than a panic, which the workspace lints forbid.
fn unreachable_url() -> Url {
    Url::parse("http://l").unwrap_or_else(|_| unreachable_url())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_modes_report_the_roles_they_play() {
        assert!(RunMode::Run.serves_http() && RunMode::Run.runs_workers());
        assert!(RunMode::Serve.serves_http() && !RunMode::Serve.runs_workers());
        assert!(!RunMode::Worker.serves_http() && RunMode::Worker.runs_workers());
        assert_eq!(RunMode::default(), RunMode::Run);
    }

    #[test]
    fn a_cidr_matches_only_addresses_inside_it() {
        let net = TrustedProxy::parse("172.16.0.0/12").expect("valid CIDR");
        assert!(net.contains("172.16.0.1".parse().expect("addr")));
        assert!(net.contains("172.31.255.254".parse().expect("addr")));
        assert!(!net.contains("172.32.0.1".parse().expect("addr")));
        assert!(!net.contains("10.0.0.1".parse().expect("addr")));
        assert_eq!(net.to_string(), "172.16.0.0/12");
    }

    #[test]
    fn a_bare_address_is_a_single_host() {
        let net = TrustedProxy::parse("10.20.0.5").expect("valid address");
        assert_eq!(net.to_string(), "10.20.0.5/32");
        assert!(net.contains("10.20.0.5".parse().expect("addr")));
        assert!(!net.contains("10.20.0.6".parse().expect("addr")));
    }

    #[test]
    fn a_slash_zero_matches_everything_of_its_family() {
        let net = TrustedProxy::parse("0.0.0.0/0").expect("valid CIDR");
        assert!(net.contains("8.8.8.8".parse().expect("addr")));
        assert!(!net.contains("2001:db8::1".parse().expect("addr")));
    }

    #[test]
    fn ipv6_networks_work_and_do_not_match_ipv4() {
        let net = TrustedProxy::parse("2001:db8::/32").expect("valid CIDR");
        assert!(net.contains("2001:db8::1".parse().expect("addr")));
        assert!(!net.contains("2001:db9::1".parse().expect("addr")));
        assert!(!net.contains("10.0.0.1".parse().expect("addr")));
    }

    #[test]
    fn an_ipv4_mapped_ipv6_address_matches_the_ipv4_network() {
        // This is how a client address arrives from a dual-stack listener.
        // Without the normalisation, an operator's `172.16.0.0/12` silently
        // stops matching and every audit entry records the proxy's IP.
        let net = TrustedProxy::parse("172.16.0.0/12").expect("valid CIDR");
        assert!(net.contains("::ffff:172.16.0.1".parse().expect("addr")));
    }

    #[test]
    fn a_host_address_with_bits_set_below_the_prefix_is_normalised() {
        let net = TrustedProxy::parse("10.1.2.3/8").expect("valid CIDR");
        assert_eq!(net.to_string(), "10.0.0.0/8");
        assert!(net.contains("10.255.255.255".parse().expect("addr")));
    }

    #[test]
    fn junk_and_impossible_prefixes_are_rejected_with_a_reason() {
        assert!(TrustedProxy::parse("not-an-address").is_err());
        assert!(TrustedProxy::parse("10.0.0.0/99").is_err());
        assert!(TrustedProxy::parse("10.0.0.0/x").is_err());
        let error = TrustedProxy::parse("10.0.0.0/64").expect_err("too long for IPv4");
        assert!(error.contains("32 bits"), "{error}");
    }

    #[test]
    fn an_ipv6_prefix_up_to_128_is_accepted() {
        assert!(TrustedProxy::parse("2001:db8::1/128").is_ok());
        assert!(TrustedProxy::parse("2001:db8::1/129").is_err());
    }

    #[test]
    fn mail_is_configured_only_with_both_a_transport_and_a_from_address() {
        let mut mail = MailConfig {
            smtp_port: 587,
            smtp_tls: "starttls".to_owned(),
            ..MailConfig::default()
        };
        assert!(!mail.is_configured());
        mail.smtp_host = Some("smtp.example.com".to_owned());
        assert!(
            !mail.is_configured(),
            "an SMTP host with no From address cannot send"
        );
        mail.from_address = Some("outhey@example.com".to_owned());
        assert!(mail.is_configured());
    }

    #[test]
    fn oauth_needs_both_halves_of_a_credential() {
        let mut oauth = OAuthConfig {
            microsoft_tenant: "common".to_owned(),
            redirect_path: "/oauth/{provider}/callback".to_owned(),
            ..OAuthConfig::default()
        };
        assert!(!oauth.google_configured());
        oauth.google_client_id = Some("id".to_owned());
        assert!(!oauth.google_configured());
        oauth.google_client_secret = Some(SecretString::from("secret"));
        assert!(oauth.google_configured());
    }

    #[test]
    fn an_encryption_key_never_shows_its_material_in_debug() {
        let key = EncryptionKey {
            version: 3,
            material: SecretString::from("this-should-never-be-printed"),
        };
        let rendered = format!("{key:?}");
        assert_eq!(rendered, "EncryptionKey { version: 3 }");
        assert!(!rendered.contains("never-be-printed"));
    }

    #[test]
    fn an_unconfigured_llm_reports_itself_as_unconfigured() {
        let llm = LlmConfig {
            provider: "none".to_owned(),
            ..LlmConfig::default()
        };
        assert!(!llm.is_configured());
        let llm = LlmConfig {
            provider: "ollama".to_owned(),
            ..llm
        };
        assert!(llm.is_configured());
    }
}
