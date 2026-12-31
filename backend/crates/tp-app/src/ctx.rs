//! `AppCtx` — the one thing every handler, job and service is handed.
//!
//! Cheap to clone (one `Arc`), so it can be axum state, worker state and
//! scheduler state without anybody thinking about it. Everything reachable
//! from it is either immutable or internally synchronised.
//!
//! What is deliberately **not** here: a mail transport, a DNS resolver, an
//! encryption envelope and a job registry with handlers in it. Those are added
//! by the packages that build them, through the seams below, rather than by
//! WP-01 inventing shapes for code that does not exist yet.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tp_db::crypto::master::Keyring;
use tp_domain::clock::{Clock, SystemClock};

use crate::config::AppConfig;
use crate::events::Bus;
use crate::jobs::registry::JobRegistry;

/// Version, commit and build date, baked in at compile time.
///
/// `/api/v1/system/info` returns this and the docs tell people to paste it into
/// a bug report — "the first thing a bug report should contain"
/// (design-api.md §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct BuildInfo {
    /// Crate version.
    pub version: &'static str,
    /// Git commit, when the build supplied one.
    pub git_sha: Option<&'static str>,
    /// RFC 3339 build timestamp, when the build supplied one.
    pub built_at: Option<&'static str>,
    /// How many migrations this binary embeds.
    pub migration_count: usize,
}

impl BuildInfo {
    /// Read the build-time environment.
    ///
    /// `OUTHEY_GIT_SHA` and `OUTHEY_BUILT_AT` are set by the Dockerfile and
    /// by CI. A local `cargo build` sets neither, and the fields are `None`
    /// rather than a fabricated value — a build that claims a commit it does
    /// not have is worse than one that admits it does not know.
    #[must_use]
    pub fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            git_sha: option_env!("OUTHEY_GIT_SHA"),
            built_at: option_env!("OUTHEY_BUILT_AT"),
            migration_count: tp_db::migrate::embedded_count(),
        }
    }

    /// `outhey 0.1.0 (git 9f2c1ab)` — the first line of the boot banner.
    #[must_use]
    pub fn banner(&self) -> String {
        match self.git_sha {
            Some(sha) => format!("outhey {} (git {})", self.version, &sha[..sha.len().min(7)]),
            None => format!("outhey {}", self.version),
        }
    }
}

/// One readiness check and its result.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReadinessCheck {
    /// Short stable name: `database`, `migrations`, `encryption`, `workers`.
    pub name: &'static str,
    /// Passing.
    pub ok: bool,
    /// One short phrase. Named subsystems are reconnaissance, which is why the
    /// untruncated form of `/readyz` is behind `TP_HEALTH_DETAIL_TOKEN`.
    pub detail: &'static str,
}

/// Subsystem readiness, as atomics.
///
/// `/healthz` never touches this — liveness must not depend on the database, or
/// a Postgres blip restarts a healthy process (design-ops-security.md §9.1).
/// `/readyz` reads it, and flips to `503` the instant a drain starts, so a load
/// balancer stops sending traffic *before* connections are refused rather than
/// after.
#[derive(Debug, Default)]
pub struct Readiness {
    database: AtomicBool,
    migrations: AtomicBool,
    encryption: AtomicBool,
    workers: AtomicBool,
    draining: AtomicBool,
    /// Unix milliseconds of the last worker heartbeat; 0 when there has been
    /// none. `i64` because that is what `chrono` hands back.
    worker_heartbeat_ms: AtomicI64,
}

impl Readiness {
    /// Mark the database reachable.
    pub fn set_database(&self, ok: bool) {
        self.database.store(ok, Ordering::Relaxed);
    }

    /// Mark the schema as understood by this binary.
    pub fn set_migrations(&self, ok: bool) {
        self.migrations.store(ok, Ordering::Relaxed);
    }

    /// Mark the keyring as loaded.
    pub fn set_encryption(&self, ok: bool) {
        self.encryption.store(ok, Ordering::Relaxed);
    }

    /// Mark the worker pool as started.
    pub fn set_workers(&self, ok: bool) {
        self.workers.store(ok, Ordering::Relaxed);
    }

    /// Record a worker heartbeat.
    pub fn heartbeat(&self, at: DateTime<Utc>) {
        self.worker_heartbeat_ms
            .store(at.timestamp_millis(), Ordering::Relaxed);
    }

    /// How long since the last worker heartbeat, in seconds. `None` when the
    /// process runs no workers or has not started them yet.
    #[must_use]
    pub fn heartbeat_age_seconds(&self, now: DateTime<Utc>) -> Option<i64> {
        let last = self.worker_heartbeat_ms.load(Ordering::Relaxed);
        if last == 0 {
            return None;
        }
        // `checked_div` rather than `/`: the workspace denies bare integer
        // division everywhere, including where the divisor is a literal.
        now.timestamp_millis()
            .saturating_sub(last)
            .checked_div(1_000)
    }

    /// Begin draining. `/readyz` goes `503` from here on, and never recovers —
    /// a process that is shutting down must not be re-added to a load balancer
    /// because one check happened to pass.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    /// Is this process shutting down?
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Ready to receive traffic.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self.is_draining()
            && self.database.load(Ordering::Relaxed)
            && self.migrations.load(Ordering::Relaxed)
            && self.encryption.load(Ordering::Relaxed)
    }

    /// The per-subsystem detail behind `/readyz?detail=1`.
    #[must_use]
    pub fn checks(&self, expects_workers: bool) -> Vec<ReadinessCheck> {
        let mut checks = vec![
            ReadinessCheck {
                name: "database",
                ok: self.database.load(Ordering::Relaxed),
                detail: "connection pool",
            },
            ReadinessCheck {
                name: "migrations",
                ok: self.migrations.load(Ordering::Relaxed),
                detail: "schema version",
            },
            ReadinessCheck {
                name: "encryption",
                ok: self.encryption.load(Ordering::Relaxed),
                detail: "keyring",
            },
        ];
        if expects_workers {
            checks.push(ReadinessCheck {
                name: "workers",
                ok: self.workers.load(Ordering::Relaxed),
                detail: "worker pool",
            });
        }
        if self.is_draining() {
            checks.push(ReadinessCheck {
                name: "draining",
                ok: false,
                detail: "shutting down",
            });
        }
        checks
    }
}

/// What [`AppCtx::build`] needs.
///
/// A struct rather than eight positional arguments, because two of them are
/// `Arc<dyn …>` and swapping them would compile.
#[derive(Debug)]
pub struct CtxParts {
    /// The connection pool.
    pub pool: PgPool,
    /// The resolved configuration.
    pub config: AppConfig,
    /// The clock. [`SystemClock`] in production, `TestClock` in tests.
    pub clock: Arc<dyn Clock>,
    /// Cancelled when shutdown is signalled. Every long-lived task selects on it.
    pub shutdown: CancellationToken,
    /// Job handlers, registered at startup.
    pub jobs: JobRegistry,
    /// The encryption keyring, built from the configured key versions.
    ///
    /// `None` only in tests that touch no encrypted column. Every path that
    /// reads or writes a mailbox credential, an OAuth token or a DKIM private
    /// key needs it, so the runtime always sets it — and the boot check refuses
    /// to start on a keyring that cannot open what is already stored.
    pub keyring: Option<Arc<Keyring>>,
    traces: crate::workflow_traces::WorkflowTraces,
}

#[derive(Debug)]
struct Inner {
    pool: PgPool,
    config: AppConfig,
    clock: Arc<dyn Clock>,
    shutdown: CancellationToken,
    started_at: DateTime<Utc>,
    build: BuildInfo,
    readiness: Readiness,
    bus: Bus,
    jobs: JobRegistry,
    keyring: Option<Arc<Keyring>>,
    traces: crate::workflow_traces::WorkflowTraces,
}

/// The shared application context.
#[derive(Debug, Clone)]
pub struct AppCtx(Arc<Inner>);

impl AppCtx {
    /// Assemble the context.
    #[must_use]
    pub fn build(parts: CtxParts) -> Self {
        let started_at = parts.clock.now();
        Self(Arc::new(Inner {
            pool: parts.pool,
            config: parts.config,
            clock: parts.clock,
            shutdown: parts.shutdown,
            started_at,
            build: BuildInfo::current(),
            readiness: Readiness::default(),
            // 1024 events: enough that a browser tab reconnecting after a
            // moment's pause does not miss anything, small enough that a
            // stalled subscriber cannot pin unbounded memory. A subscriber that
            // does fall behind gets a `resync` rather than silently-dropped
            // events (design-backend.md §15.3).
            bus: Bus::new(1024),
            jobs: parts.jobs,
            keyring: parts.keyring,
            traces: parts.traces,
        }))
    }

    /// The connection pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.0.pool
    }

    /// The encryption keyring.
    ///
    /// `None` only in tests that touch no encrypted column. Callers that need
    /// to open a stored credential should treat `None` as a configuration
    /// fault, not fall back to plaintext.
    #[must_use]
    pub fn keyring(&self) -> Option<&Arc<Keyring>> {
        self.0.keyring.as_ref()
    }

    /// The resolved configuration.
    #[must_use]
    pub fn config(&self) -> &AppConfig {
        &self.0.config
    }

    /// The clock. Never call `Utc::now()` directly; call this.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.0.clock
    }

    /// Now, according to the clock this context was built with.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        self.0.clock.now()
    }

    /// The shutdown token. Every long-lived task must select on it.
    #[must_use]
    pub fn shutdown(&self) -> &CancellationToken {
        &self.0.shutdown
    }

    /// When this process started.
    #[must_use]
    pub fn started_at(&self) -> DateTime<Utc> {
        self.0.started_at
    }

    /// How long this process has been up, in seconds.
    #[must_use]
    pub fn uptime_seconds(&self) -> i64 {
        (self.now() - self.0.started_at).num_seconds().max(0)
    }

    /// Version, commit, build date, migration count.
    #[must_use]
    pub fn build_info(&self) -> BuildInfo {
        self.0.build
    }

    /// Subsystem readiness.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.0.readiness
    }

    /// The in-process event bus behind SSE and webhook dispatch.
    #[must_use]
    pub fn bus(&self) -> &Bus {
        &self.0.bus
    }

    /// The job handlers registered at startup.
    #[must_use]
    pub fn jobs(&self) -> &JobRegistry {
        &self.0.jobs
    }

    pub(crate) fn traces(&self) -> &crate::workflow_traces::WorkflowTraces {
        &self.0.traces
    }

    /// Stop the exporter once all worker and web requests have drained.
    pub async fn shutdown_traces(&self) {
        self.traces().shutdown().await;
    }

    /// Is billing enabled on this instance?
    ///
    /// Off means no Stripe client is constructed, no billing route is mounted,
    /// and every entitlement is unlimited (design-backend.md §5.6).
    #[must_use]
    pub fn billing_enabled(&self) -> bool {
        self.0.config.billing.enabled
    }
}

/// A context with the system clock, for the ordinary production path.
impl CtxParts {
    /// Build parts with [`SystemClock`] and an empty job registry.
    #[must_use]
    pub fn new(pool: PgPool, config: AppConfig, shutdown: CancellationToken) -> Self {
        Self {
            pool,
            config,
            clock: Arc::new(SystemClock),
            shutdown,
            jobs: JobRegistry::new(),
            keyring: None,
            traces: crate::workflow_traces::WorkflowTraces::default(),
        }
    }

    /// Read the optional trace destination only in the server process.
    #[must_use]
    pub fn with_workflow_traces(mut self) -> Self {
        self.traces =
            crate::workflow_traces::WorkflowTraces::from_env(self.config.llm.model.as_deref());
        self
    }

    /// Attach the encryption keyring.
    ///
    /// The runtime always calls this. It is a builder step rather than a
    /// constructor argument so the many tests that touch no encrypted column
    /// stay unchanged.
    #[must_use]
    pub fn with_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Replace the clock — the hook every scheduler test uses.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replace the job registry.
    #[must_use]
    pub fn with_jobs(mut self, jobs: JobRegistry) -> Self {
        self.jobs = jobs;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_process_is_not_ready_until_every_subsystem_reports() {
        let readiness = Readiness::default();
        assert!(
            !readiness.is_ready(),
            "must fail closed before boot finishes"
        );

        readiness.set_database(true);
        assert!(!readiness.is_ready());
        readiness.set_migrations(true);
        assert!(!readiness.is_ready());
        readiness.set_encryption(true);
        assert!(readiness.is_ready());
    }

    #[test]
    fn draining_makes_readiness_fail_immediately_and_permanently() {
        let readiness = Readiness::default();
        readiness.set_database(true);
        readiness.set_migrations(true);
        readiness.set_encryption(true);
        assert!(readiness.is_ready());

        readiness.begin_drain();
        assert!(!readiness.is_ready());
        // Everything still reports healthy, and it still must not be ready:
        // the load balancer has to drain before connections are refused.
        readiness.set_database(true);
        assert!(!readiness.is_ready());
        assert!(readiness.is_draining());
    }

    #[test]
    fn checks_include_workers_only_when_this_process_runs_them() {
        let readiness = Readiness::default();
        let serve_only = readiness.checks(false);
        assert!(!serve_only.iter().any(|check| check.name == "workers"));
        let with_workers = readiness.checks(true);
        assert!(with_workers.iter().any(|check| check.name == "workers"));
    }

    #[test]
    fn a_drain_is_visible_in_the_detailed_checks() {
        let readiness = Readiness::default();
        readiness.begin_drain();
        let checks = readiness.checks(false);
        let drain = checks
            .iter()
            .find(|check| check.name == "draining")
            .expect("draining must be reported");
        assert!(!drain.ok);
    }

    #[test]
    fn heartbeat_age_is_none_until_a_worker_reports() {
        let readiness = Readiness::default();
        let now = DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        assert_eq!(readiness.heartbeat_age_seconds(now), None);

        readiness.heartbeat(now - chrono::Duration::seconds(45));
        assert_eq!(readiness.heartbeat_age_seconds(now), Some(45));
    }

    #[test]
    fn build_info_never_invents_a_commit_it_does_not_have() {
        let info = BuildInfo::current();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(info.migration_count >= 76);
        // A local build sets neither; whichever way this build went, the
        // banner must not contain the word "unknown" or an empty parenthesis.
        let banner = info.banner();
        assert!(banner.starts_with("outhey "));
        assert!(!banner.contains("()"));
        assert!(!banner.contains("unknown"));
    }

    #[test]
    fn the_banner_shortens_a_full_commit_sha() {
        let info = BuildInfo {
            version: "1.2.3",
            git_sha: Some("9f2c1abcdef0123456789"),
            built_at: None,
            migration_count: 76,
        };
        assert_eq!(info.banner(), "outhey 1.2.3 (git 9f2c1ab)");
    }

    #[test]
    fn a_short_sha_is_not_truncated_past_its_length() {
        let info = BuildInfo {
            version: "1.2.3",
            git_sha: Some("9f2"),
            built_at: None,
            migration_count: 76,
        };
        assert_eq!(info.banner(), "outhey 1.2.3 (git 9f2)");
    }
}
