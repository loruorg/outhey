//! The connection pool, and the arithmetic that sizes it.
//!
//! `research-deliverability.md` §12.6 flagged connection count as the one place
//! "Postgres-only" could quietly become "one more service than expected".
//! design-backend.md §6.2 resolves it with a **computed** budget rather than a
//! default number: every consumer of a connection is counted explicitly, the
//! total is printed at boot, and `outhey doctor` compares it against the
//! server's `max_connections`. That turns a 3 a.m. `FATAL: sorry, too many
//! clients already` into a startup message with the arithmetic in it.
//!
//! The other thing this module owns is the **tenant-isolation boundary at the
//! connection level**. The schema's RLS policies read `tp_current_workspace()`,
//! which reads the `app.workspace_id` session setting. A connection that
//! returns to the pool still carrying a workspace's id would hand the next
//! borrower that workspace's rows. So:
//!
//! - `after_connect` clears the `app.*` settings on every new connection;
//! - `after_release` clears them again every time a connection goes back;
//! - and [`crate::tx::WorkspaceScope`] sets them *transaction-locally* on the
//!   normal path, so Postgres resets them at commit without our help.
//!
//! Three layers for one invariant, because the failure mode is silent
//! cross-tenant reads.

use std::fmt;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::ConnectOptions as _;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};

use crate::error::DbError;

/// SQL that clears every tenancy setting on a connection.
///
/// Run on connect and on release. `set_config(name, '', false)` sets the
/// session value; `tp_current_workspace()` maps `''` to `NULL`, and every RLS
/// policy compares `workspace_id = tp_current_workspace()`, which is `NULL` —
/// so a connection with no scope applied sees **no** tenant rows. Failing
/// closed is the whole point.
pub(crate) const CLEAR_TENANCY_SQL: &str = "select \
     set_config('app.workspace_id', '', false), \
     set_config('app.workspace_group_id', '', false), \
     set_config('app.user_id', '', false), \
     set_config('app.actor_kind', '', false)";

/// Which roles this process is playing.
///
/// Hand-rolled rather than pulling in `bitflags` for two flags: the whole type
/// is twelve lines and the crate would be a dependency in every build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Roles(u8);

impl Roles {
    /// Serve HTTP.
    pub const SERVE: Self = Self(0b01);
    /// Run the scheduler and the worker pool.
    pub const WORKER: Self = Self(0b10);
    /// Both, in one process. The compose default (`outhey run`).
    pub const BOTH: Self = Self(0b11);
    /// Neither — a one-shot command such as `migrate` or `config`.
    pub const NONE: Self = Self(0);

    /// Does this set include `other`?
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The short name used in `application_name`, so `pg_stat_activity` shows
    /// which kind of process a connection belongs to.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self.0 {
            0b01 => "serve",
            0b10 => "worker",
            0b11 => "run",
            _ => "cli",
        }
    }
}

impl fmt::Display for Roles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Everything the pool needs. Built by the binary's config layer from
/// `DATABASE_*` and the `TP_*` variables that affect connection count.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    /// `DATABASE_URL`. Held as a secret so a `#[derive(Debug)]` anywhere in the
    /// call graph cannot print the password.
    pub url: SecretString,
    /// `DATABASE_MIGRATION_URL` — a higher-privilege DSN used only for
    /// migrations, so the runtime role can be DDL-less. Falls back to `url`.
    pub migration_url: Option<SecretString>,
    /// `DATABASE_MAX_CONNECTIONS`. When set this is the hard ceiling; when
    /// unset the computed budget is used.
    pub max_connections: Option<u32>,
    /// `DATABASE_MIN_CONNECTIONS`. Warm connections held open.
    pub min_connections: u32,
    /// `DATABASE_ACQUIRE_TIMEOUT`.
    pub acquire_timeout: Duration,
    /// `DATABASE_STATEMENT_TIMEOUT`, applied with `SET` on connect.
    pub statement_timeout: Duration,
    /// `DATABASE_STATEMENT_CACHE`. **Must be 0 behind PgBouncer in
    /// transaction mode** — prepared statements and transaction pooling are
    /// incompatible, and the symptom is an intermittent
    /// "prepared statement does not exist".
    pub statement_cache: usize,
    /// `TP_DB_CONNECT_TIMEOUT`. How long to keep retrying a cold start.
    pub connect_timeout: Duration,
    /// `TP_DB_SSL_ROOT_CERT` — CA bundle for a managed Postgres that requires
    /// verified TLS. `sslmode` itself belongs in the DSN.
    pub ssl_root_cert: Option<PathBuf>,
    /// `TP_WORKER_CONCURRENCY`. Counted into the budget.
    pub worker_concurrency: u32,
    /// Connections reserved for HTTP handlers. `None` uses the documented 16.
    pub http_pool: Option<u32>,
    /// `TP_AUTO_MIGRATE`.
    pub auto_migrate: bool,
}

impl DatabaseConfig {
    /// The DSN migrations should use.
    #[must_use]
    pub fn migration_dsn(&self) -> &SecretString {
        self.migration_url.as_ref().unwrap_or(&self.url)
    }

    /// True when the statement cache is disabled, which is the PgBouncer
    /// transaction-mode configuration.
    #[must_use]
    pub const fn pgbouncer_transaction_mode(&self) -> bool {
        self.statement_cache == 0
    }
}

/// The computed connection budget, itemised.
///
/// Returned rather than just the total so the boot log and `outhey doctor`
/// can print the arithmetic instead of a bare number. "36 connections" invites
/// an argument; "16 http + 10 workers + 1 listener + 7 advisory + 2 headroom"
/// answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionBudget {
    /// Connections for HTTP handlers.
    pub http: u32,
    /// Worker slots plus two for the claim loop and the heartbeat.
    pub workers: u32,
    /// `PgListener` holds its own dedicated connection, whatever the roles.
    pub listener: u32,
    /// One per singleton guarded by a session advisory lock
    /// (design-backend.md §5.5 lists seven).
    pub advisory: u32,
    /// Slack for the reaper's one-off queries and for a slow release.
    pub headroom: u32,
    /// What the operator configured, if anything.
    pub configured: Option<u32>,
}

impl ConnectionBudget {
    /// What the process needs if nothing constrains it.
    #[must_use]
    pub const fn required(&self) -> u32 {
        self.http + self.workers + self.listener + self.advisory + self.headroom
    }

    /// What the pool will actually be built with.
    ///
    /// An explicit `DATABASE_MAX_CONNECTIONS` wins even when it is below the
    /// requirement — the operator may be sharing a small managed instance and
    /// would rather queue than be refused. [`Self::is_undersized`] is how that
    /// choice becomes visible instead of mysterious.
    #[must_use]
    pub fn effective(&self) -> u32 {
        // A pool of zero can never hand out a connection; treat 0 as "unset"
        // rather than building a pool that deadlocks on first use.
        match self.configured {
            Some(configured) if configured > 0 => configured,
            _ => self.required(),
        }
    }

    /// The configured ceiling is below what the roles need.
    #[must_use]
    pub fn is_undersized(&self) -> bool {
        self.effective() < self.required()
    }

    /// The arithmetic, as one line for the boot log and `doctor`.
    #[must_use]
    pub fn explain(&self) -> String {
        let mut line = format!(
            "{} http + {} workers + {} listener + {} advisory + {} headroom = {} required",
            self.http,
            self.workers,
            self.listener,
            self.advisory,
            self.headroom,
            self.required()
        );
        if let Some(configured) = self.configured {
            let _ = write!(
                line,
                "; DATABASE_MAX_CONNECTIONS={configured} is the ceiling in force"
            );
        }
        line
    }
}

/// Count every consumer of a connection for the roles this process runs.
///
/// Nothing here is a guess; each term names a specific thing that holds a
/// connection (design-backend.md §6.2).
///
/// IMAP IDLE connections are deliberately **absent**: an idling mailbox is one
/// tokio task and one TCP socket holding no pooled `PgConnection`, and acquires
/// one only when it has something to write. That is the detail that keeps 500
/// mailboxes from needing 500 database connections.
#[must_use]
pub fn budget_for(cfg: &DatabaseConfig, roles: Roles) -> ConnectionBudget {
    ConnectionBudget {
        http: if roles.contains(Roles::SERVE) {
            cfg.http_pool.unwrap_or(16)
        } else {
            0
        },
        workers: if roles.contains(Roles::WORKER) {
            // +2: the claim loop and the heartbeat writer are not job slots but
            // do hold connections.
            cfg.worker_concurrency.saturating_add(2)
        } else {
            0
        },
        listener: 1,
        advisory: if roles.contains(Roles::WORKER) { 7 } else { 0 },
        headroom: 2,
        configured: cfg.max_connections,
    }
}

/// The pool ceiling for these roles. Convenience over [`budget_for`].
#[must_use]
pub fn size_for(cfg: &DatabaseConfig, roles: Roles) -> u32 {
    budget_for(cfg, roles).effective()
}

/// Build `PgConnectOptions` from a DSN.
///
/// This is the one place a plaintext password exists in memory, and it does not
/// escape: the options are consumed by `connect_with` and never stored.
fn connect_options(
    dsn: &SecretString,
    cfg: &DatabaseConfig,
    roles: Roles,
) -> Result<PgConnectOptions, DbError> {
    let mut opts: PgConnectOptions = dsn.expose_secret().parse().map_err(|error| {
        // The parser's own words go to the log, not into the error.
        //
        // Two reasons, and the second is the one that made this a `&'static str`
        // rather than a `format!`. First, sqlx builds some of these messages by
        // quoting the input it choked on, and the input here is a DSN with a
        // password in it — "deliberately does not echo the DSN" was true of the
        // *format string* and not of `{error}`. Second, `DbError::Config`'s
        // `Display` reaches `job.last_error`, which `v1/jobs.rs` serialises
        // verbatim to any principal holding `Permission::JobRead`; that this
        // particular site runs at pool construction, long before a job exists,
        // is an argument about reachability rather than about the type, and the
        // type is what the next author will be working against.
        //
        // The operator loses nothing: the parser's message is on the line below,
        // against the same request id, and this failure is fatal at startup so
        // the two are printed together.
        tracing::error!(
            error = %error,
            "DATABASE_URL is not a valid PostgreSQL connection string"
        );
        DbError::Config(
            "DATABASE_URL is not a valid PostgreSQL connection string. The parser's own \
             message is in the log line for this failure, not here — it can quote the \
             connection string, and the connection string carries the password.",
        )
    })?;

    opts = opts
        .application_name(&format!("outhey-{}", roles.as_str()))
        .statement_cache_capacity(cfg.statement_cache)
        // Statements at debug, slow statements at warn. A 250 ms query in this
        // product is doing something wrong and the operator should be able to
        // see which one without turning on a profiler.
        .log_statements(tracing::log::LevelFilter::Debug)
        .log_slow_statements(tracing::log::LevelFilter::Warn, Duration::from_millis(250));

    if let Some(root_cert) = &cfg.ssl_root_cert {
        // Supplying a CA bundle without also demanding verification would be
        // decorative, so raise the mode when it is still at a non-verifying
        // default.
        opts = opts.ssl_root_cert(root_cert);
        if matches!(
            opts.get_ssl_mode(),
            PgSslMode::Prefer | PgSslMode::Allow | PgSslMode::Disable | PgSslMode::Require
        ) {
            opts = opts.ssl_mode(PgSslMode::VerifyFull);
        }
    }

    Ok(opts)
}

/// Build the pool without opening a connection.
///
/// The pool connects on first use. Two callers need this:
///
/// - the HTTP edge tests, which exercise `/healthz`, the problem+json shape and
///   the middleware order with no database in reach (and this environment has
///   none — SPEC.md §6);
/// - `outhey config`, which must print the effective configuration on a host
///   where Postgres is not running yet, because that is exactly when an
///   operator needs to check it.
///
/// Every hook from [`connect`] is installed identically, so a lazy pool that
/// does eventually connect behaves the same — including clearing the tenancy
/// settings on connect and on release.
pub fn connect_lazy(cfg: &DatabaseConfig, roles: Roles) -> Result<PgPool, DbError> {
    let opts = connect_options(&cfg.url, cfg, roles)?;
    Ok(pool_options(cfg, roles).connect_lazy_with(opts))
}

/// The pool options both [`connect`] and [`connect_lazy`] use.
///
/// One function, so a lazy pool cannot drift from a connected one — in
/// particular so it cannot lose the `after_release` hook that is the
/// tenant-isolation boundary.
fn pool_options(cfg: &DatabaseConfig, roles: Roles) -> PgPoolOptions {
    let budget = budget_for(cfg, roles);
    let max = budget.effective();
    // `min_connections` above `max_connections` makes sqlx try to open more
    // connections than the semaphore permits and the pool never becomes ready.
    let min = cfg.min_connections.min(max);

    // `set_config` rather than `SET`, so the value is a bind parameter and the
    // statement stays a `&'static str`. sqlx 0.9 refuses a runtime-built SQL
    // string without an explicit audit wrapper, and it is right to.
    let statement_timeout_ms = cfg.statement_timeout.as_millis().min(u128::from(u32::MAX));
    let statement_timeout = format!("{statement_timeout_ms}ms");

    PgPoolOptions::new()
        .max_connections(max)
        .min_connections(min)
        .acquire_timeout(cfg.acquire_timeout)
        .idle_timeout(Some(Duration::from_mins(10)))
        .max_lifetime(Some(Duration::from_mins(30)))
        // Costs a round trip on every acquire; `max_lifetime` already retires
        // stale connections and a broken one surfaces as a query error we
        // retry anyway.
        .test_before_acquire(false)
        .after_connect(move |conn, _meta| {
            // `after_connect` takes a `Fn`, so nothing may be moved out of the
            // closure's environment; clone the one owned value per connection.
            let statement_timeout = statement_timeout.clone();
            Box::pin(async move {
                // Belt and braces: a runaway query must not hold a connection
                // forever, and a transaction left open must not hold row locks
                // across an SMTP round trip. The 15 s
                // `idle_in_transaction_session_timeout` is also what turns the
                // "no network call inside a transaction" rule from a review
                // convention into a loud error (design-backend.md §6.4).
                sqlx::query(
                    "select set_config('statement_timeout', $1, false), \
                            set_config('idle_in_transaction_session_timeout', '15s', false), \
                            set_config('lock_timeout', '5s', false)",
                )
                .bind(statement_timeout)
                .execute(&mut *conn)
                .await?;
                // A fresh connection has no tenancy context. Setting it
                // explicitly rather than relying on "never set" means a pooler
                // that hands us a reused backend cannot smuggle one in.
                sqlx::query(CLEAR_TENANCY_SQL).execute(&mut *conn).await?;
                Ok(())
            })
        })
        .after_release(|conn, _meta| {
            Box::pin(async move {
                // The tenant-isolation boundary. A connection returning to the
                // pool must carry no workspace. If this statement fails the
                // connection is dropped rather than reused, because a
                // connection whose scope we could not clear is exactly the one
                // that must not be handed to another tenant.
                match sqlx::query(CLEAR_TENANCY_SQL).execute(&mut *conn).await {
                    Ok(_) => Ok(true),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "could not clear the tenancy context on release; discarding the connection"
                        );
                        Ok(false)
                    }
                }
            })
        })
}

/// Connect, retrying while the database comes up.
///
/// On a cold `docker compose up` the app container starts before Postgres is
/// accepting connections. "Connection refused" in the first 30 seconds is
/// normal and is logged at `debug`; after that it is a `warn` with the elapsed
/// time, so an operator watching the logs sees the difference between "starting"
/// and "stuck" (design-ops-security.md §6.1 step 4).
pub async fn connect(cfg: &DatabaseConfig, roles: Roles) -> Result<PgPool, DbError> {
    let budget = budget_for(cfg, roles);
    let max = budget.effective();
    let options = pool_options(cfg, roles);
    let opts = connect_options(&cfg.url, cfg, roles)?;

    let started = std::time::Instant::now();
    let mut attempt: u32 = 0;
    loop {
        attempt = attempt.saturating_add(1);
        match options.clone().connect_with(opts.clone()).await {
            Ok(pool) => {
                if attempt > 1 {
                    tracing::info!(
                        attempts = attempt,
                        elapsed_ms = started.elapsed().as_millis(),
                        "database connected"
                    );
                }
                tracing::debug!(
                    max_connections = max,
                    budget = %budget.explain(),
                    roles = %roles,
                    "connection pool built"
                );
                return Ok(pool);
            }
            Err(error) => {
                let elapsed = started.elapsed();
                if elapsed >= cfg.connect_timeout {
                    return Err(DbError::Unreachable {
                        detail: format!(
                            "gave up after {}s and {attempt} attempts: {error}",
                            elapsed.as_secs()
                        ),
                    });
                }
                if elapsed < Duration::from_secs(30) {
                    tracing::debug!(%error, attempt, "database not ready yet");
                } else {
                    tracing::warn!(
                        %error,
                        attempt,
                        waited_s = elapsed.as_secs(),
                        "still cannot reach the database"
                    );
                }
                // Linear-then-capped: fast enough that a 2-second-late Postgres
                // costs nothing, slow enough not to hammer a server that is
                // genuinely refusing.
                let backoff = Duration::from_millis(250)
                    .saturating_mul(attempt.min(8))
                    .min(Duration::from_secs(2));
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DatabaseConfig {
        DatabaseConfig {
            url: SecretString::from("postgres://outhey:pw@db:5432/outhey"),
            migration_url: None,
            max_connections: None,
            min_connections: 2,
            acquire_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(30),
            statement_cache: 100,
            connect_timeout: Duration::from_mins(1),
            ssl_root_cert: None,
            worker_concurrency: 8,
            http_pool: None,
            auto_migrate: true,
        }
    }

    #[test]
    fn roles_compose_and_name_themselves() {
        assert!(Roles::BOTH.contains(Roles::SERVE));
        assert!(Roles::BOTH.contains(Roles::WORKER));
        assert!(!Roles::SERVE.contains(Roles::WORKER));
        assert_eq!(Roles::SERVE.union(Roles::WORKER), Roles::BOTH);
        assert_eq!(Roles::BOTH.as_str(), "run");
        assert_eq!(Roles::NONE.as_str(), "cli");
    }

    #[test]
    fn the_documented_default_budget_is_thirty_six() {
        // design-backend.md §6.2 states 16 + 10 + 1 + 7 + 2 = 36 for the
        // default single container. If this number changes, the sizing note in
        // docs/self-host/scaling.md changes with it.
        let budget = budget_for(&cfg(), Roles::BOTH);
        assert_eq!(budget.http, 16);
        assert_eq!(budget.workers, 10);
        assert_eq!(budget.listener, 1);
        assert_eq!(budget.advisory, 7);
        assert_eq!(budget.headroom, 2);
        assert_eq!(budget.required(), 36);
    }

    #[test]
    fn a_serve_only_process_does_not_pay_for_worker_connections() {
        let budget = budget_for(&cfg(), Roles::SERVE);
        assert_eq!(budget.workers, 0);
        assert_eq!(budget.advisory, 0);
        assert_eq!(budget.required(), 16 + 1 + 2);
    }

    #[test]
    fn a_worker_only_process_does_not_pay_for_http_connections() {
        let budget = budget_for(&cfg(), Roles::WORKER);
        assert_eq!(budget.http, 0);
        assert_eq!(budget.required(), 10 + 1 + 7 + 2);
    }

    #[test]
    fn an_explicit_ceiling_wins_and_is_reported_as_undersized() {
        let mut cfg = cfg();
        cfg.max_connections = Some(20);
        let budget = budget_for(&cfg, Roles::BOTH);
        assert_eq!(budget.effective(), 20);
        assert!(budget.is_undersized());
        assert!(budget.explain().contains("36 required"));
        assert!(budget.explain().contains("DATABASE_MAX_CONNECTIONS=20"));
    }

    #[test]
    fn a_generous_ceiling_is_not_undersized() {
        let mut cfg = cfg();
        cfg.max_connections = Some(80);
        let budget = budget_for(&cfg, Roles::BOTH);
        assert_eq!(budget.effective(), 80);
        assert!(!budget.is_undersized());
    }

    #[test]
    fn a_zero_ceiling_falls_back_rather_than_building_a_pool_that_deadlocks() {
        let mut cfg = cfg();
        cfg.max_connections = Some(0);
        assert_eq!(size_for(&cfg, Roles::BOTH), 36);
    }

    #[test]
    fn raising_worker_concurrency_raises_the_budget_one_for_one() {
        let mut cfg = cfg();
        cfg.worker_concurrency = 32;
        assert_eq!(
            budget_for(&cfg, Roles::BOTH).required(),
            16 + 34 + 1 + 7 + 2
        );
    }

    #[test]
    fn the_migration_dsn_falls_back_to_the_runtime_dsn() {
        let mut cfg = cfg();
        assert_eq!(cfg.migration_dsn().expose_secret(), cfg.url.expose_secret());
        cfg.migration_url = Some(SecretString::from("postgres://migrator@db/outhey"));
        assert_eq!(
            cfg.migration_dsn().expose_secret(),
            "postgres://migrator@db/outhey"
        );
    }

    #[test]
    fn a_disabled_statement_cache_is_recognised_as_pgbouncer_mode() {
        let mut cfg = cfg();
        assert!(!cfg.pgbouncer_transaction_mode());
        cfg.statement_cache = 0;
        assert!(cfg.pgbouncer_transaction_mode());
    }

    #[test]
    fn a_junk_dsn_is_refused_without_echoing_it() {
        let mut cfg = cfg();
        cfg.url = SecretString::from("this is not a dsn; password=hunter2");
        let error = connect_options(&cfg.url.clone(), &cfg, Roles::SERVE).expect_err("must refuse");
        let text = error.to_string();
        assert!(text.contains("not a valid PostgreSQL connection string"));
        assert!(
            !text.contains("hunter2"),
            "the DSN holds the password and must never appear in an error: {text}"
        );
    }

    #[test]
    fn the_application_name_identifies_the_role_in_pg_stat_activity() {
        let cfg = cfg();
        let opts = connect_options(&cfg.url.clone(), &cfg, Roles::WORKER).expect("valid dsn");
        assert_eq!(opts.get_application_name(), Some("outhey-worker"));
    }

    #[test]
    fn clearing_tenancy_blanks_every_setting_the_rls_policies_read() {
        // The migrations' policies read app.workspace_id, app.workspace_group_id,
        // app.user_id and app.actor_kind (0001_foundation.sql). Missing one from
        // the reset would leave a stale value on a pooled connection.
        for setting in [
            "app.workspace_id",
            "app.workspace_group_id",
            "app.user_id",
            "app.actor_kind",
        ] {
            assert!(
                CLEAR_TENANCY_SQL.contains(setting),
                "{setting} is read by an RLS policy but is not cleared on release"
            );
        }
    }
}
