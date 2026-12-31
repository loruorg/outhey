//! The guarded egress layer. **Every** outbound connection goes through it.
//!
//! design-ops-security.md §10.7 calls this "the highest-risk area in the
//! product, because unusually many of its core features are, by design,
//! 'connect to a host the user typed'". A mailbox's IMAP host, a webhook URL, a
//! tracking domain and a CSV import URL are all attacker-influenced strings
//! that end in a socket.
//!
//! # The connect path
//!
//! ```text
//! 1. Parse. Reject unknown schemes and URL userinfo.
//! 2. Resolve with hickory — never getaddrinfo, which cannot be pinned.
//! 3. Validate EVERY A/AAAA answer. If ANY is denied, refuse the whole
//!    connection — filtering to the allowed ones would let a hostname with one
//!    public and one private record through.
//! 4. Unwrap IPv4-mapped, NAT64, 6to4 and Teredo forms and re-validate.
//! 5. Connect to a PINNED address from step 3. Never hand a hostname to the
//!    connector. TLS still uses the original hostname for SNI.
//! 6. Enforce the port allowlist for this purpose.
//! 7. Re-check the socket's actual peer address after connect.
//! 8. On refusal: count it, and return a reason that names the range.
//! ```
//!
//! Step 5 is what defeats DNS rebinding: there is no second resolution to
//! poison. Step 7 is the belt to that braces — if anything between us and the
//! kernel produced a different peer than we asked for, we find out before a
//! single byte is written.
//!
//! # What this module deliberately does not do
//!
//! It does not read configuration. `tp-mail` cannot depend on `tp-app`, and
//! should not: [`EgressPolicy`] is a plain value that the composition root
//! fills in from `TP_EGRESS_ALLOW_CIDRS`, `TP_EGRESS_ALLOW_PRIVATE` and
//! `TP_OFFLINE_MODE`. That also makes the whole guard testable without an
//! environment.

pub mod ranges;

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use url::Url;

use crate::error::{MailError, Result};

pub use ranges::{IpCidr, is_public, reserved_reason};

/// What an outbound connection is *for*.
///
/// The purpose selects the policy — private-range treatment, port allowlist,
/// scheme allowlist, redirect budget — because "the operator typed an S3
/// endpoint into `.env`" and "a workspace member typed a webhook URL into a
/// form" deserve opposite defaults. design-ops-security.md §10.7.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// A mailbox's user-supplied IMAP or SMTP host.
    MailboxMail,
    /// A workspace-configured outbound webhook.
    Webhook,
    /// A workspace-configured integration endpoint (Slack, n8n, Make).
    Integration,
    /// Media or a CSV the user asked us to fetch.
    MediaFetch,
    /// A remote image referenced by *inbound* mail. Attacker-supplied, and off
    /// by default at a layer above this one.
    RemoteImage,
    /// A provider OAuth token endpoint.
    OAuthToken,
    /// An MTA-STS policy file, fetched over HTTPS per RFC 8461 §3.3.
    MtaStsPolicy,
    /// Something the operator put in `.env`: OIDC issuer, LLM base URL, S3
    /// endpoint, SMTP relay. They are trusted, so private ranges are allowed.
    OperatorConfigured,
    /// The ACME directory. Operator-configured, but public-only.
    Acme,
}

impl Purpose {
    /// A stable label for metrics and audit entries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MailboxMail => "mailbox_mail",
            Self::Webhook => "webhook",
            Self::Integration => "integration",
            Self::MediaFetch => "media_fetch",
            Self::RemoteImage => "remote_image",
            Self::OAuthToken => "oauth_token",
            Self::MtaStsPolicy => "mta_sts_policy",
            Self::OperatorConfigured => "operator_configured",
            Self::Acme => "acme",
        }
    }

    /// Is a private destination acceptable for this purpose without an explicit
    /// `TP_EGRESS_ALLOW_CIDRS` entry?
    ///
    /// Only for operator-configured destinations. Everything else — including
    /// the legitimate internal-mail-server case — must be allow-listed by CIDR,
    /// which is the graduated control design-ops-security.md §10.7.6 asks for.
    #[must_use]
    pub const fn private_allowed_by_default(self) -> bool {
        matches!(self, Self::OperatorConfigured)
    }

    /// The URL schemes this purpose may use. Empty means "not a URL purpose".
    // One arm per purpose, even where two purposes currently allow the same
    // schemes: this is the policy table from design-ops-security.md §10.7, and
    // a purpose's answer must be changeable without disturbing another's.
    #[allow(
        clippy::match_same_arms,
        reason = "a per-purpose policy table; arms must stay independent"
    )]
    #[must_use]
    pub const fn schemes(self) -> &'static [&'static str] {
        match self {
            Self::MailboxMail => &["smtp", "smtps", "imap", "imaps"],
            Self::Webhook => &["http", "https"],
            Self::Integration
            | Self::MediaFetch
            | Self::RemoteImage
            | Self::OAuthToken
            | Self::MtaStsPolicy
            | Self::Acme => &["https"],
            Self::OperatorConfigured => &["http", "https"],
        }
    }

    /// How many redirects this purpose may follow before we give up.
    ///
    /// `RemoteImage` gets zero: an attacker-supplied URL that we follow is an
    /// attacker-supplied URL we did not validate.
    #[must_use]
    pub const fn max_redirects(self) -> u8 {
        match self {
            Self::MailboxMail | Self::RemoteImage => 0,
            Self::Webhook
            | Self::Integration
            | Self::MediaFetch
            | Self::OAuthToken
            | Self::MtaStsPolicy
            | Self::OperatorConfigured
            | Self::Acme => 3,
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why the guard said no.
///
/// Every variant names something an operator can act on. A generic "blocked"
/// would make the legitimate internal-mail-server case (§10.7.6) unsupportable,
/// because the operator would not know which CIDR to allow-list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenialReason {
    /// The address is in a built-in reserved range. Carries the range's name.
    Reserved(&'static str),
    /// The address matched `TP_EGRESS_DENY_CIDRS`.
    DeniedCidr(IpCidr),
    /// The port is not in this purpose's allowlist.
    Port(u16),
    /// The scheme is not one this purpose may use.
    Scheme(String),
    /// The URL carried `user:password@`, which is an authorization-smuggling
    /// shape and never legitimate for a machine-to-machine call.
    UserInfo,
    /// `TP_OFFLINE_MODE` is on.
    Offline,
    /// The hostname resolved to nothing usable.
    NoAddresses,
    /// The host string is not a hostname or an IP literal.
    InvalidHost(String),
    /// The socket's peer after connect was not the address we pinned. Either a
    /// rebinding attempt or something rewriting our traffic; both are refusals.
    Rebound {
        /// What we validated and asked for.
        expected: SocketAddr,
        /// What the kernel actually gave us.
        actual: SocketAddr,
    },
    /// Too many redirects for this purpose.
    RedirectBudget(u8),
}

impl DenialReason {
    /// A stable label for the `outhey_egress_blocked_total{reason}` counter.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Reserved(_) => "reserved_range",
            Self::DeniedCidr(_) => "denied_cidr",
            Self::Port(_) => "port",
            Self::Scheme(_) => "scheme",
            Self::UserInfo => "userinfo",
            Self::Offline => "offline_mode",
            Self::NoAddresses => "no_addresses",
            Self::InvalidHost(_) => "invalid_host",
            Self::Rebound { .. } => "dns_rebinding",
            Self::RedirectBudget(_) => "redirect_budget",
        }
    }
}

impl fmt::Display for DenialReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved(reason) => write!(f, "address is in a reserved range ({reason})"),
            Self::DeniedCidr(cidr) => write!(f, "address matches the denied range {cidr}"),
            Self::Port(port) => write!(f, "port {port} is not allowed for this purpose"),
            Self::Scheme(scheme) => write!(f, "scheme `{scheme}` is not allowed for this purpose"),
            Self::UserInfo => f.write_str("the URL carries credentials in its userinfo"),
            Self::Offline => f.write_str("offline mode is enabled"),
            Self::NoAddresses => f.write_str("the hostname resolved to no usable address"),
            Self::InvalidHost(host) => write!(f, "`{host}` is not a valid host"),
            Self::Rebound { expected, actual } => write!(
                f,
                "connected peer {actual} is not the validated address {expected}"
            ),
            Self::RedirectBudget(max) => write!(f, "more than {max} redirects"),
        }
    }
}

/// A refusal, with enough context for the audit entry design-ops-security.md
/// §10.7.2 step 9 requires.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{purpose}: {host}: {reason}")]
pub struct EgressDenial {
    /// What was being attempted.
    pub purpose: Purpose,
    /// The host as the user supplied it.
    pub host: String,
    /// The specific address that failed, when one address was at fault.
    pub addr: Option<IpAddr>,
    /// Why.
    pub reason: DenialReason,
}

impl EgressDenial {
    fn new(purpose: Purpose, host: impl Into<String>, reason: DenialReason) -> Self {
        let denial = Self {
            purpose,
            host: host.into(),
            addr: None,
            reason,
        };
        denial.count();
        denial
    }

    fn with_addr(
        purpose: Purpose,
        host: impl Into<String>,
        addr: IpAddr,
        reason: DenialReason,
    ) -> Self {
        let denial = Self {
            purpose,
            host: host.into(),
            addr: Some(addr),
            reason,
        };
        denial.count();
        denial
    }

    /// design-ops-security.md §12: `outhey_egress_blocked_total{reason,purpose}`
    /// is an alerting series — a non-zero rate is either a misconfiguration or
    /// someone probing the internal network, and both are worth a look.
    fn count(&self) {
        metrics::counter!(
            "outhey_egress_blocked_total",
            "reason" => self.reason.label(),
            "purpose" => self.purpose.as_str(),
        )
        .increment(1);
        tracing::warn!(
            purpose = self.purpose.as_str(),
            host = %self.host,
            addr = ?self.addr,
            reason = self.reason.label(),
            "egress refused"
        );
    }
}

/// The operator-set policy. Filled in by the composition root from the config
/// layer; `tp-mail` never reads an environment variable itself.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    /// `TP_EGRESS_ALLOW_PRIVATE`. Blanket permission, last resort. Turning this
    /// on is auditable and `doctor` reports it as a finding.
    pub allow_private: bool,
    /// `TP_EGRESS_ALLOW_CIDRS`. The recommended control: exactly the internal
    /// hosts that must be reachable, and nothing else.
    pub allow_cidrs: Vec<IpCidr>,
    /// `TP_EGRESS_DENY_CIDRS`, applied on top of the built-in reserved list and
    /// *before* `allow_cidrs`, so an explicit deny always wins.
    pub deny_cidrs: Vec<IpCidr>,
    /// `TP_EGRESS_ALLOW_PORTS_MAIL`. Narrowing this stops the mailbox
    /// connector being used as a port scanner.
    pub allow_ports_mail: Vec<u16>,
    /// `TP_EGRESS_MAX_REDIRECTS`, capped further per purpose.
    pub max_redirects: u8,
    /// `TP_EGRESS_MAX_RESPONSE_BYTES`.
    pub max_response_bytes: u64,
    /// `TP_EGRESS_TIMEOUT` — the total budget for one outbound operation.
    pub timeout: Duration,
    /// The TCP connect budget. Shorter than [`Self::timeout`] on purpose: a
    /// host that does not accept in a few seconds is down, and a mail worker
    /// blocked on it is a worker not sending.
    pub connect_timeout: Duration,
    /// `TP_OFFLINE_MODE`. The auditable form of "no phone-home": every outbound
    /// call fails closed with [`DenialReason::Offline`].
    pub offline_mode: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_private: false,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            allow_ports_mail: vec![25, 465, 587, 993, 143, 2525],
            max_redirects: 3,
            max_response_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(10),
            offline_mode: false,
        }
    }
}

impl EgressPolicy {
    /// A policy that permits loopback, for tests that stand up a server on
    /// `127.0.0.1`.
    ///
    /// Not `#[cfg(test)]`: the integration tests in `backend/tests/` are their
    /// own crates and cannot see this crate's test cfg. It is still safe to
    /// ship — it is an explicit, named opt-in that an operator would have to
    /// call from Rust, not a configuration value anyone can set by accident.
    #[must_use]
    pub fn permissive_loopback() -> Self {
        Self {
            allow_cidrs: ["127.0.0.0/8", "::1/128"]
                .iter()
                .filter_map(|c| c.parse().ok())
                .collect(),
            ..Self::default()
        }
    }

    /// Which ports this purpose may reach.
    ///
    /// `None` means "any", which only `OperatorConfigured` gets.
    #[must_use]
    pub fn allowed_ports(&self, purpose: Purpose) -> Option<&[u16]> {
        match purpose {
            Purpose::MailboxMail => Some(&self.allow_ports_mail),
            Purpose::Webhook => Some(&[80, 443]),
            Purpose::Integration
            | Purpose::MediaFetch
            | Purpose::RemoteImage
            | Purpose::OAuthToken
            | Purpose::MtaStsPolicy
            | Purpose::Acme => Some(&[443]),
            Purpose::OperatorConfigured => None,
        }
    }

    /// The redirect budget for this purpose: the smaller of the operator's cap
    /// and the purpose's own ceiling.
    #[must_use]
    pub fn redirect_budget(&self, purpose: Purpose) -> u8 {
        self.max_redirects.min(purpose.max_redirects())
    }
}

/// A destination that has been resolved and validated, ready to connect to.
///
/// The `host` is kept alongside the pinned addresses because TLS still needs
/// the *name* for SNI and certificate verification even though the socket is
/// opened against the *address*.
#[derive(Debug, Clone)]
pub struct PinnedTarget {
    /// The hostname as supplied, punycode-normalised.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Every address that passed validation, in resolution order.
    pub addrs: Vec<SocketAddr>,
}

impl PinnedTarget {
    /// The address we will actually dial first.
    #[must_use]
    pub fn primary(&self) -> Option<SocketAddr> {
        self.addrs.first().copied()
    }
}

/// A connected, validated TCP stream plus the evidence of what it connected to.
#[derive(Debug)]
pub struct GuardedTcp {
    /// The socket.
    pub stream: TcpStream,
    /// The peer, re-read from the socket after connect rather than assumed.
    pub peer: SocketAddr,
    /// The hostname, for SNI.
    pub host: String,
}

/// The future a [`HostResolver`] returns.
pub type ResolveFuture<'a> =
    std::pin::Pin<Box<dyn core::future::Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;

/// Resolves hostnames for the guard.
///
/// A trait rather than a concrete resolver for one reason: the rebinding test
/// needs a resolver that answers "public" the first time and "private" the
/// second, and there is no way to arrange that against a real one.
///
/// Written with an explicit boxed future rather than `#[async_trait]` so that a
/// crate implementing it — including this workspace's integration tests, which
/// are their own crates — does not have to take a dependency on the macro.
pub trait HostResolver: fmt::Debug + Send + Sync + 'static {
    /// Every A and AAAA answer for `host`, in whatever order the resolver gave.
    fn resolve_host<'a>(&'a self, host: &'a str) -> ResolveFuture<'a>;
}

/// A resolver that always returns the same addresses.
///
/// Two real uses beyond tests: pinning a mail host whose DNS is unreliable, and
/// running under `TP_OFFLINE_MODE` where a lookup must not be attempted at all.
#[derive(Debug, Clone)]
pub struct StaticResolver {
    addrs: Vec<IpAddr>,
}

impl StaticResolver {
    /// A resolver answering every name with `addrs`.
    #[must_use]
    pub fn new(addrs: Vec<IpAddr>) -> Self {
        Self { addrs }
    }

    /// A resolver answering every name with loopback.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new(vec![IpAddr::from([127, 0, 0, 1])])
    }
}

impl HostResolver for StaticResolver {
    fn resolve_host<'a>(&'a self, _host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move { Ok(self.addrs.clone()) })
    }
}

/// The guard itself. Cheap to clone; share one per process.
#[derive(Debug, Clone)]
pub struct EgressGuard {
    policy: Arc<EgressPolicy>,
    resolver: Arc<dyn HostResolver>,
}

impl EgressGuard {
    /// Build a guard from a policy and a resolver.
    #[must_use]
    pub fn new(policy: EgressPolicy, resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            policy: Arc::new(policy),
            resolver,
        }
    }

    /// The policy in force.
    #[must_use]
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// The resolver, for callers that need name lookups of their own.
    #[must_use]
    pub fn resolver(&self) -> &Arc<dyn HostResolver> {
        &self.resolver
    }

    /// Validate a single address against the policy for `purpose`.
    ///
    /// The ordering is deliberate and is the whole security argument:
    ///
    /// 1. **Expand first.** `::ffff:127.0.0.1` is checked as *both* itself and
    ///    `127.0.0.1`. Skipping this is the most common bypass.
    /// 2. **Explicit deny wins.** `TP_EGRESS_DENY_CIDRS` is checked before any
    ///    allow, so an operator can carve a hole out of their own allowance.
    /// 3. **Then allow.** A `TP_EGRESS_ALLOW_CIDRS` hit, or
    ///    `TP_EGRESS_ALLOW_PRIVATE`, or an operator-configured purpose, lets an
    ///    otherwise-reserved address through.
    /// 4. **Otherwise the built-in reserved list decides.**
    pub fn check_addr(
        &self,
        purpose: Purpose,
        host: &str,
        addr: IpAddr,
    ) -> Result<(), EgressDenial> {
        for candidate in ranges::expand(addr) {
            if let Some(cidr) = self
                .policy
                .deny_cidrs
                .iter()
                .find(|cidr| cidr.contains(candidate))
            {
                return Err(EgressDenial::with_addr(
                    purpose,
                    host,
                    candidate,
                    DenialReason::DeniedCidr(*cidr),
                ));
            }
            if self
                .policy
                .allow_cidrs
                .iter()
                .any(|cidr| cidr.contains(candidate))
            {
                continue;
            }
            if self.policy.allow_private || purpose.private_allowed_by_default() {
                continue;
            }
            if let Some(reason) = ranges::reserved_reason(candidate) {
                return Err(EgressDenial::with_addr(
                    purpose,
                    host,
                    candidate,
                    DenialReason::Reserved(reason),
                ));
            }
        }
        Ok(())
    }

    /// Validate a port against the policy for `purpose`.
    pub fn check_port(&self, purpose: Purpose, host: &str, port: u16) -> Result<(), EgressDenial> {
        match self.policy.allowed_ports(purpose) {
            None => Ok(()),
            Some(allowed) if allowed.contains(&port) => Ok(()),
            Some(_) => Err(EgressDenial::new(purpose, host, DenialReason::Port(port))),
        }
    }

    /// Validate a URL's shape: scheme, absence of userinfo, and port.
    ///
    /// Returns the `(host, port)` to resolve. Does no I/O — call
    /// [`EgressGuard::resolve`] next, or [`EgressGuard::connect`] to do both.
    pub fn check_url(&self, purpose: Purpose, url: &Url) -> Result<(String, u16), EgressDenial> {
        if self.policy.offline_mode {
            return Err(EgressDenial::new(
                purpose,
                url.as_str(),
                DenialReason::Offline,
            ));
        }
        let scheme = url.scheme();
        if !purpose.schemes().contains(&scheme) {
            return Err(EgressDenial::new(
                purpose,
                url.as_str(),
                DenialReason::Scheme(scheme.to_owned()),
            ));
        }
        // `https://user:pass@internal/` is an authorization-smuggling shape and
        // has no legitimate machine-to-machine use. Refuse it outright rather
        // than stripping it, so the operator sees the URL they typed rejected.
        if !url.username().is_empty() || url.password().is_some() {
            return Err(EgressDenial::new(
                purpose,
                url.as_str(),
                DenialReason::UserInfo,
            ));
        }
        let Some(host) = url.host_str() else {
            return Err(EgressDenial::new(
                purpose,
                url.as_str(),
                DenialReason::InvalidHost(String::new()),
            ));
        };
        let port = url.port_or_known_default().unwrap_or(match scheme {
            "http" => 80,
            "imap" => 143,
            "imaps" => 993,
            "smtp" => 587,
            "smtps" => 465,
            _ => 443,
        });
        self.check_port(purpose, host, port)?;
        Ok((host.trim_matches(['[', ']']).to_owned(), port))
    }

    /// Resolve a hostname and validate every answer.
    ///
    /// An IP literal short-circuits the resolver but not the checks. A hostname
    /// resolving to a mix of public and private addresses is refused **whole**:
    /// filtering to the public ones would let an attacker who controls a DNS
    /// zone pick which address we connect to on retry.
    pub async fn resolve(&self, purpose: Purpose, host: &str, port: u16) -> Result<PinnedTarget> {
        if self.policy.offline_mode {
            return Err(EgressDenial::new(purpose, host, DenialReason::Offline).into());
        }
        self.check_port(purpose, host, port)?;

        let host = normalize_host(host).ok_or_else(|| {
            EgressDenial::new(purpose, host, DenialReason::InvalidHost(host.into()))
        })?;

        let addrs = if let Ok(literal) = host.parse::<IpAddr>() {
            vec![literal]
        } else {
            self.resolver.resolve_host(&host).await?
        };

        if addrs.is_empty() {
            return Err(EgressDenial::new(purpose, &host, DenialReason::NoAddresses).into());
        }
        for addr in &addrs {
            self.check_addr(purpose, &host, *addr)?;
        }

        Ok(PinnedTarget {
            addrs: addrs
                .into_iter()
                .map(|addr| SocketAddr::new(addr, port))
                .collect(),
            host,
            port,
        })
    }

    /// Resolve, validate, connect to a pinned address, and re-check the peer.
    ///
    /// Tries each validated address in order so that a host with a dead A
    /// record and a live AAAA record still works — but only addresses that
    /// already passed step 3 are ever dialled, so the fallback cannot widen the
    /// blast radius.
    pub async fn connect(&self, purpose: Purpose, host: &str, port: u16) -> Result<GuardedTcp> {
        let target = self.resolve(purpose, host, port).await?;
        let mut last: Option<MailError> = None;

        for addr in &target.addrs {
            let attempt =
                tokio::time::timeout(self.policy.connect_timeout, TcpStream::connect(addr)).await;
            let stream = match attempt {
                Err(_) => {
                    last = Some(MailError::Timeout(self.policy.connect_timeout));
                    continue;
                }
                Ok(Err(err)) => {
                    last = Some(MailError::Network(err));
                    continue;
                }
                Ok(Ok(stream)) => stream,
            };

            // Step 7. We asked the kernel for a specific address; ask it what it
            // actually gave us. A mismatch here means something between us and
            // the socket rewrote the destination, which is exactly the shape a
            // rebinding attack takes when the connector re-resolves internally.
            let peer = stream.peer_addr().map_err(MailError::Network)?;
            if peer != *addr {
                return Err(EgressDenial::with_addr(
                    purpose,
                    &target.host,
                    peer.ip(),
                    DenialReason::Rebound {
                        expected: *addr,
                        actual: peer,
                    },
                )
                .into());
            }
            // And re-run the full policy against the address we are actually
            // holding a socket to, because the cost is a few integer compares
            // and the alternative is trusting a check that ran a moment ago.
            self.check_addr(purpose, &target.host, peer.ip())?;

            let _ = stream.set_nodelay(true);
            return Ok(GuardedTcp {
                stream,
                peer,
                host: target.host.clone(),
            });
        }

        Err(last.unwrap_or_else(|| {
            MailError::Network(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no validated address could be connected to",
            ))
        }))
    }

    /// Build a `reqwest` client pinned to this URL's validated addresses.
    ///
    /// `ClientBuilder::resolve` installs a static host→address override, so the
    /// client never performs its own lookup. Redirects are disabled at the
    /// client level: following one inside `reqwest` would skip every check
    /// above. Callers that need redirects re-enter [`Self::http_get`] with the
    /// `Location`, which re-runs the whole path.
    pub async fn http_client(&self, purpose: Purpose, url: &Url) -> Result<reqwest::Client> {
        let (host, port) = self.check_url(purpose, url)?;
        let target = self.resolve(purpose, &host, port).await?;

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(self.policy.timeout)
            .connect_timeout(self.policy.connect_timeout)
            .referer(false)
            .user_agent(concat!("outhey/", env!("CARGO_PKG_VERSION")));
        for addr in &target.addrs {
            builder = builder.resolve(&host, *addr);
        }
        builder
            .build()
            .map_err(|err| MailError::Http(err.to_string()))
    }

    /// A guarded GET that follows redirects manually, re-validating each hop.
    ///
    /// Returns the body, truncated at `TP_EGRESS_MAX_RESPONSE_BYTES`. The
    /// `Authorization` header is never carried across an origin change — that
    /// is the leak that turns a redirect-following fetcher into a credential
    /// exfiltration primitive.
    pub async fn http_get(&self, purpose: Purpose, url: &Url) -> Result<GuardedResponse> {
        let budget = self.policy.redirect_budget(purpose);
        let mut current = url.clone();

        for hop in 0..=budget {
            let client = self.http_client(purpose, &current).await?;
            let response = client
                .get(current.clone())
                .send()
                .await
                .map_err(|err| MailError::Http(err.to_string()))?;
            let status = response.status();

            if status.is_redirection() {
                if hop == budget {
                    return Err(EgressDenial::new(
                        purpose,
                        current.as_str(),
                        DenialReason::RedirectBudget(budget),
                    )
                    .into());
                }
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| MailError::Http("redirect without a Location".into()))?;
                current = current
                    .join(location)
                    .map_err(|err| MailError::Http(format!("bad redirect target: {err}")))?;
                continue;
            }

            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = read_capped(response, self.policy.max_response_bytes).await?;
            return Ok(GuardedResponse {
                status: status.as_u16(),
                content_type,
                body,
                final_url: current,
            });
        }

        Err(EgressDenial::new(purpose, url.as_str(), DenialReason::RedirectBudget(budget)).into())
    }
}

/// What a guarded fetch returned.
#[derive(Debug, Clone)]
pub struct GuardedResponse {
    /// The HTTP status.
    pub status: u16,
    /// The `Content-Type`, if any. Never trusted for dispatch — callers verify
    /// magic bytes — but recorded for diagnostics.
    pub content_type: Option<String>,
    /// The body, truncated at the policy cap.
    pub body: Vec<u8>,
    /// The URL the response actually came from, after redirects.
    pub final_url: Url,
}

impl GuardedResponse {
    /// The body as UTF-8, lossily. Every format we fetch this way — MTA-STS
    /// policies, JSON token responses — is text.
    #[must_use]
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

/// Read a response body, stopping at `cap` bytes.
///
/// Streaming rather than `bytes()` so a server advertising a 4 GB body cannot
/// make us allocate it before we notice.
async fn read_capped(response: reqwest::Response, cap: u64) -> Result<Vec<u8>> {
    use futures::StreamExt as _;

    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| MailError::Http(err.to_string()))?;
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(chunk.get(..take).unwrap_or_default());
        if out.len() >= cap {
            break;
        }
    }
    Ok(out)
}

/// Normalise a host string to the form we will resolve and pin.
///
/// * strips `[`/`]` from bracketed IPv6 literals,
/// * lowercases,
/// * strips a single trailing dot (`example.com.` and `example.com` must not be
///   two different allow-list entries),
/// * rejects anything with whitespace, a NUL, or an embedded `/` or `@`, which
///   are the shapes that smuggle a second destination past a naive parser.
///
/// IDN is *not* transcoded here. `url::Url` has already punycoded the host of a
/// URL, and a mailbox host arrives from a form that punycodes it at the API
/// edge; re-encoding here would give two code paths one job.
#[must_use]
pub fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c == '\0' || c == '/' || c == '@' || c == '\\')
    {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Fixed(Vec<IpAddr>);

    impl HostResolver for Fixed {
        fn resolve_host<'a>(&'a self, _host: &'a str) -> ResolveFuture<'a> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    fn guard_with(policy: EgressPolicy, addrs: &[&str]) -> EgressGuard {
        let addrs = addrs.iter().filter_map(|a| a.parse().ok()).collect();
        EgressGuard::new(policy, Arc::new(Fixed(addrs)))
    }

    #[test]
    fn normalize_rejects_smuggling_shapes() {
        assert_eq!(normalize_host("EXAMPLE.com."), Some("example.com".into()));
        assert_eq!(normalize_host("[::1]"), Some("::1".into()));
        assert!(normalize_host("evil.com/../internal").is_none());
        assert!(normalize_host("user@internal").is_none());
        assert!(normalize_host("a b").is_none());
        assert!(normalize_host("").is_none());
    }

    #[tokio::test]
    async fn mixed_public_and_private_answers_are_refused_whole() {
        let guard = guard_with(EgressPolicy::default(), &["93.184.216.34", "10.0.0.5"]);
        let err = guard
            .resolve(Purpose::Webhook, "split.example", 443)
            .await
            .expect_err("a private answer must sink the whole resolution");
        assert!(matches!(err, MailError::Egress(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn allow_cidr_permits_exactly_that_range() {
        let policy = EgressPolicy {
            allow_cidrs: vec!["10.0.0.0/24".parse().unwrap()],
            ..EgressPolicy::default()
        };
        let guard = guard_with(policy, &["10.0.0.5"]);
        guard
            .resolve(Purpose::MailboxMail, "mail.internal", 993)
            .await
            .expect("an allow-listed internal mail server must be reachable");

        let guard = guard_with(
            EgressPolicy {
                allow_cidrs: vec!["10.0.0.0/24".parse().unwrap()],
                ..EgressPolicy::default()
            },
            &["10.0.1.5"],
        );
        guard
            .resolve(Purpose::MailboxMail, "other.internal", 993)
            .await
            .expect_err("a neighbouring range must stay blocked");
    }

    #[tokio::test]
    async fn deny_cidr_beats_allow_cidr() {
        let policy = EgressPolicy {
            allow_private: true,
            deny_cidrs: vec!["10.0.0.0/24".parse().unwrap()],
            ..EgressPolicy::default()
        };
        let guard = guard_with(policy, &["10.0.0.5"]);
        let err = guard
            .resolve(Purpose::MailboxMail, "carved.internal", 993)
            .await
            .expect_err("an explicit deny must beat allow_private");
        assert!(matches!(err, MailError::Egress(_)));
    }

    #[tokio::test]
    async fn offline_mode_fails_closed() {
        let policy = EgressPolicy {
            offline_mode: true,
            ..EgressPolicy::default()
        };
        let guard = guard_with(policy, &["93.184.216.34"]);
        let err = guard
            .resolve(Purpose::Webhook, "example.com", 443)
            .await
            .expect_err("offline mode must refuse");
        match err {
            MailError::Egress(denial) => assert_eq!(denial.reason, DenialReason::Offline),
            other => panic!("expected an offline denial, got {other:?}"),
        }
    }

    #[test]
    fn userinfo_urls_are_refused() {
        let guard = guard_with(EgressPolicy::default(), &["93.184.216.34"]);
        let url: Url = "https://user:secret@example.com/hook".parse().unwrap();
        let denial = guard
            .check_url(Purpose::Webhook, &url)
            .expect_err("credentials in a URL are never legitimate here");
        assert_eq!(denial.reason, DenialReason::UserInfo);
    }

    #[test]
    fn port_allowlist_is_per_purpose() {
        let guard = guard_with(EgressPolicy::default(), &[]);
        guard
            .check_port(Purpose::MailboxMail, "mail.example", 993)
            .expect("993 is a mail port");
        guard
            .check_port(Purpose::MailboxMail, "mail.example", 22)
            .expect_err("22 is not, and the connector is not a port scanner");
        guard
            .check_port(Purpose::Webhook, "example.com", 8080)
            .expect_err("a webhook may only use 80 or 443");
        guard
            .check_port(Purpose::OperatorConfigured, "minio.internal", 9000)
            .expect("the operator typed this one into .env");
    }
}
