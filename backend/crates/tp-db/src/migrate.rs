//! The migration runner and the startup schema gate.
//!
//! Migrations are plain SQL files in `backend/migrations`, embedded at compile
//! time with `sqlx::migrate!` — a file read, not a database connection, so
//! `docker build` never needs Postgres.
//!
//! **Forward-only. No down migrations.** A down migration against a table
//! holding mailbox credentials and send history is a footgun that will
//! eventually be run on production by an operator debugging at night. Rollback
//! is restore-from-backup and the docs say so (design-backend.md §6.3).
//!
//! Two things happen here that sqlx's own `Migrator::run` does not do:
//!
//! 1. **An advisory lock we hold ourselves.** N containers starting at once
//!    must apply migrations once. sqlx has its own locking, but we take
//!    `pg_advisory_lock(0x7EA1_9111)` on a dedicated connection so the *whole*
//!    sequence — read history, decide, apply, verify — is serialised, and so
//!    the wait is observable and bounded rather than an opaque block.
//! 2. **A gate with a decision table.** Behind, ahead, checksum drift and
//!    "pending but auto-migrate is off" are four different operator situations
//!    with four different fixes, and each gets its own message.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::migrate::{Migrate as _, Migrator};
use sqlx::{Connection as _, PgConnection};

use crate::error::{DbError, MigrationError};

/// Every migration in `backend/migrations`, embedded at compile time.
///
/// The path is relative to this crate's manifest directory
/// (`backend/crates/tp-db`), so it resolves to `backend/migrations`.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// The advisory-lock key that serialises migration across processes.
///
/// `0x7EA1_9111` — "TEA1" plus a version nibble, from
/// design-ops-security.md §6.1 step 6. It is a single 64-bit key rather than
/// the `(classid, objid)` pair used for the runtime singletons in
/// design-backend.md §5.5, because those two lock spaces are separate in
/// PostgreSQL and migration must not collide with a running scheduler's lock.
const MIGRATION_LOCK_KEY: i64 = 0x7EA1_9111;

/// How long to wait for another process to finish migrating before giving up.
const LOCK_TIMEOUT: Duration = Duration::from_mins(5);

/// sqlx's migration tracking table. Named explicitly rather than taken from a
/// default, because every read of the history in this module must agree with
/// every write.
const MIGRATIONS_TABLE: &str = "_sqlx_migrations";

/// What the gate found, and what it did about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Highest version embedded in this binary.
    pub binary_version: i64,
    /// Highest version applied in the database, before this run.
    pub database_version: Option<i64>,
    /// How many migrations this binary embeds.
    pub embedded_count: usize,
    /// How many were already applied when this process started.
    pub applied_before: usize,
    /// Versions applied by this process, in order.
    pub applied_now: Vec<i64>,
    /// Versions that are pending and were deliberately not applied.
    pub pending: Vec<i64>,
    /// How long the whole sequence took, including waiting for the lock.
    pub elapsed: Duration,
}

impl MigrationReport {
    /// Nothing to do — the database already matched.
    #[must_use]
    pub fn is_up_to_date(&self) -> bool {
        self.applied_now.is_empty() && self.pending.is_empty()
    }

    /// The boot-banner line: `migrations ........ applied 76 of 76`.
    #[must_use]
    pub fn banner_line(&self) -> String {
        let applied = self.applied_before + self.applied_now.len();
        if self.applied_now.is_empty() {
            format!("applied {applied} of {}", self.embedded_count)
        } else {
            format!(
                "applied {applied} of {} ({} new)",
                self.embedded_count,
                self.applied_now.len()
            )
        }
    }
}

/// One migration and whether the database has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMigration {
    /// Numeric version from the file name.
    pub version: i64,
    /// Description from the file name.
    pub description: String,
    /// Already applied.
    pub applied: bool,
    /// Runs outside a transaction (`-- no-transaction` directive).
    pub no_transaction: bool,
    /// Hex of the embedded file's checksum, truncated for display.
    pub checksum: String,
}

/// The plan `outhey migrate --dry-run` prints.
pub async fn plan(dsn: &SecretString) -> Result<Vec<PlannedMigration>, DbError> {
    let mut conn = connect_direct(dsn).await?;
    conn.ensure_migrations_table(MIGRATIONS_TABLE)
        .await
        .map_err(|error| MigrationError::HistoryUnreadable(error.to_string()))?;
    let applied = applied_versions(&mut conn).await?;
    let plan = MIGRATOR
        .iter()
        .map(|migration| PlannedMigration {
            version: migration.version,
            description: migration.description.to_string(),
            applied: applied
                .iter()
                .any(|(version, _)| *version == migration.version),
            no_transaction: migration.no_tx,
            checksum: short_checksum(&migration.checksum),
        })
        .collect();
    let _ = conn.close().await;
    Ok(plan)
}

/// Apply everything pending, under the advisory lock.
///
/// Uses the migration DSN when one is configured, so the runtime role can stay
/// DDL-less (design-ops-security.md §5.2).
pub async fn run(dsn: &SecretString, up_to: Option<i64>) -> Result<MigrationReport, DbError> {
    check_schema(dsn, MigrationMode::Apply { up_to }).await
}

#[derive(Clone, Copy)]
enum MigrationMode {
    Check,
    Apply { up_to: Option<i64> },
}

impl MigrationMode {
    fn should_apply(self, version: i64) -> bool {
        match self {
            Self::Check => false,
            Self::Apply { up_to } => up_to.is_none_or(|target| version <= target),
        }
    }
}

async fn check_schema(dsn: &SecretString, mode: MigrationMode) -> Result<MigrationReport, DbError> {
    let started = Instant::now();
    let mut conn = connect_direct(dsn).await?;

    acquire_lock(&mut conn).await?;
    let result = apply_locked(&mut conn, mode, started).await;
    // Release even on failure: holding the lock after a failed migration would
    // block every other container until this connection dies.
    release_lock(&mut conn).await;
    let _ = conn.close().await;

    result
}

/// The startup gate (design-backend.md §6.3).
///
/// | Situation | Behaviour |
/// |---|---|
/// | up to date | proceed |
/// | behind, `auto_migrate` | apply, log each, proceed |
/// | behind, no `auto_migrate` | `MigrationError::Pending` |
/// | ahead | `MigrationError::DatabaseAhead`, always |
/// | checksum drift | `MigrationError::ChecksumMismatch` |
pub async fn assert_compatible(
    migration_dsn: &SecretString,
    auto_migrate: bool,
) -> Result<MigrationReport, DbError> {
    // The application login cannot create or read the migration history.
    let mode = if auto_migrate {
        MigrationMode::Apply { up_to: None }
    } else {
        MigrationMode::Check
    };
    let report = check_schema(migration_dsn, mode).await?;
    if report.pending.is_empty() {
        return Ok(report);
    }

    Err(MigrationError::Pending {
        count: report.pending.len(),
        versions: report
            .pending
            .iter()
            .map(|version| format!("{version:04}"))
            .collect::<Vec<_>>()
            .join(", "),
    }
    .into())
}

// ── internals ───────────────────────────────────────────────────────────────

/// A single connection outside the pool.
///
/// Migrations need a connection that is not subject to the pool's
/// `statement_timeout` (a `create index` on a large table takes longer than
/// 30 s) and that can hold a session advisory lock for the whole run.
async fn connect_direct(dsn: &SecretString) -> Result<PgConnection, DbError> {
    let mut conn = PgConnection::connect(dsn.expose_secret())
        .await
        .map_err(|error| DbError::Unreachable {
            // `error` here can be a parse failure on the DSN; sqlx's own
            // formatting does not echo the password.
            detail: error.to_string(),
        })?;

    // DDL is allowed to take as long as it takes. The advisory lock is what
    // stops two processes doing it at once; a timeout here would abort a
    // legitimate long index build halfway.
    sqlx::raw_sql(
        "set statement_timeout = 0; \
         set idle_in_transaction_session_timeout = 0; \
         set lock_timeout = '30s'; \
         set application_name = 'outhey-migrate'",
    )
    .execute(&mut conn)
    .await?;

    Ok(conn)
}

async fn acquire_lock(conn: &mut PgConnection) -> Result<(), DbError> {
    let started = Instant::now();
    loop {
        let taken: bool = sqlx::query_scalar("select pg_try_advisory_lock($1)")
            .bind(MIGRATION_LOCK_KEY)
            .fetch_one(&mut *conn)
            .await?;
        if taken {
            return Ok(());
        }
        if started.elapsed() >= LOCK_TIMEOUT {
            return Err(MigrationError::LockTimeout {
                waited: started.elapsed(),
            }
            .into());
        }
        tracing::info!("another process is applying migrations; waiting");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn release_lock(conn: &mut PgConnection) {
    if let Err(error) = sqlx::query("select pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(conn)
        .await
    {
        // Not fatal: closing the connection releases it anyway.
        tracing::debug!(%error, "could not release the migration advisory lock explicitly");
    }
}

async fn apply_locked(
    conn: &mut PgConnection,
    mode: MigrationMode,
    started: Instant,
) -> Result<MigrationReport, DbError> {
    conn.ensure_migrations_table(MIGRATIONS_TABLE)
        .await
        .map_err(|error| MigrationError::HistoryUnreadable(error.to_string()))?;

    let applied = applied_versions(conn).await?;
    check_no_drift(&applied)?;
    check_not_ahead(&applied)?;

    let applied_before = applied.len();
    let mut applied_now = Vec::new();
    let mut pending = Vec::new();

    for migration in MIGRATOR.iter() {
        if applied
            .iter()
            .any(|(version, _)| *version == migration.version)
        {
            continue;
        }
        if !mode.should_apply(migration.version) {
            pending.push(migration.version);
            continue;
        }

        let step_started = Instant::now();
        conn.apply(MIGRATIONS_TABLE, migration)
            .await
            .map_err(|error| MigrationError::Failed {
                version: migration.version,
                detail: error.to_string(),
            })?;
        tracing::info!(
            version = migration.version,
            description = %migration.description,
            took_ms = step_started.elapsed().as_millis(),
            "migration applied"
        );
        applied_now.push(migration.version);
    }

    Ok(MigrationReport {
        binary_version: binary_version(),
        database_version: applied
            .iter()
            .map(|(version, _)| *version)
            .chain(applied_now.iter().copied())
            .max(),
        embedded_count: MIGRATOR.iter().count(),
        applied_before,
        applied_now,
        pending,
        elapsed: started.elapsed(),
    })
}

/// `(version, checksum)` for every row in `_sqlx_migrations`.
async fn applied_versions(conn: &mut PgConnection) -> Result<Vec<(i64, Vec<u8>)>, DbError> {
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("select version, checksum from _sqlx_migrations order by version")
            .fetch_all(conn)
            .await
            .map_err(|error| MigrationError::HistoryUnreadable(error.to_string()))?;
    Ok(rows)
}

/// Refuse to run against a schema built by a newer binary.
fn check_not_ahead(applied: &[(i64, Vec<u8>)]) -> Result<(), MigrationError> {
    let embedded_max = binary_version();
    let Some(db_max) = applied.iter().map(|(version, _)| *version).max() else {
        return Ok(());
    };
    let unknown = applied
        .iter()
        .any(|(version, _)| !MIGRATOR.iter().any(|m| m.version == *version));
    if unknown || db_max > embedded_max {
        return Err(MigrationError::DatabaseAhead {
            db_version: db_max,
            binary_version: embedded_max,
        });
    }
    Ok(())
}

/// Refuse to run when an applied migration's file has been edited since.
fn check_no_drift(applied: &[(i64, Vec<u8>)]) -> Result<(), MigrationError> {
    for (version, checksum) in applied {
        let Some(migration) = MIGRATOR.iter().find(|m| m.version == *version) else {
            // Handled by `check_not_ahead`, which produces the better message.
            continue;
        };
        if migration.checksum.as_ref() != checksum.as_slice() {
            return Err(MigrationError::ChecksumMismatch {
                version: *version,
                description: migration.description.to_string(),
            });
        }
    }
    Ok(())
}

/// Highest version this binary embeds, or 0 when there are none.
#[must_use]
pub fn binary_version() -> i64 {
    MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0)
}

/// How many migrations this binary embeds. Reported by `/api/v1/system/info`
/// and by `outhey version`.
#[must_use]
pub fn embedded_count() -> usize {
    MIGRATOR.iter().count()
}

fn short_checksum(checksum: &[u8]) -> String {
    checksum
        .iter()
        .take(4)
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_mode_never_applies_a_migration() {
        use super::MigrationMode::{Apply, Check};

        assert!(!Check.should_apply(1));
        assert!(Apply { up_to: None }.should_apply(10));
        let limited = Apply { up_to: Some(10) };
        assert!(limited.should_apply(10));
        assert!(!limited.should_apply(11));
    }

    #[test]
    fn the_migrations_directory_is_embedded_and_not_empty() {
        // A build that silently embedded nothing would boot fine and then fail
        // on the first query, which is a much worse place to find out.
        assert!(
            embedded_count() >= 76,
            "expected the 76 committed migrations, found {}",
            embedded_count()
        );
    }

    #[test]
    fn versions_are_unique_and_ascending() {
        let versions: Vec<i64> = MIGRATOR.iter().map(|m| m.version).collect();
        let mut sorted = versions.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            versions, sorted,
            "migration versions must be unique and already in ascending order"
        );
    }

    #[test]
    fn every_migration_is_forward_only() {
        // sqlx classifies a file as Up, Down or Simple. A Down file in this
        // tree would mean somebody added a rollback path.
        for migration in MIGRATOR.iter() {
            assert!(
                !matches!(
                    migration.migration_type,
                    sqlx::migrate::MigrationType::ReversibleDown
                ),
                "migration {} is a down migration; migrations here are forward-only",
                migration.version
            );
        }
    }

    #[test]
    fn the_binary_version_is_the_highest_embedded_version() {
        let highest = MIGRATOR.iter().map(|m| m.version).max().unwrap_or(0);
        assert_eq!(binary_version(), highest);
    }

    #[test]
    fn a_database_holding_an_unknown_migration_is_refused() {
        // The downgrade case: the operator ran a newer image, then rolled back.
        let applied = vec![(1_i64, vec![0u8]), (999_999_i64, vec![0u8])];
        let error = check_not_ahead(&applied).expect_err("must refuse to run");
        assert!(matches!(error, MigrationError::DatabaseAhead { .. }));
        assert!(error.to_string().contains("You have downgraded"));
    }

    #[test]
    fn a_database_at_or_below_the_binary_version_is_accepted() {
        let applied: Vec<(i64, Vec<u8>)> = MIGRATOR
            .iter()
            .take(3)
            .map(|m| (m.version, m.checksum.to_vec()))
            .collect();
        assert!(check_not_ahead(&applied).is_ok());
        assert!(check_no_drift(&applied).is_ok());
    }

    #[test]
    fn an_edited_applied_migration_is_caught_by_its_checksum() {
        let first = MIGRATOR.iter().next().expect("at least one migration");
        let applied = vec![(first.version, vec![0xde, 0xad, 0xbe, 0xef])];
        let error = check_no_drift(&applied).expect_err("must detect the edit");
        match error {
            MigrationError::ChecksumMismatch { version, .. } => {
                assert_eq!(version, first.version);
            }
            other => panic!("expected a checksum mismatch, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_database_is_not_ahead() {
        assert!(check_not_ahead(&[]).is_ok());
    }

    #[test]
    fn the_banner_line_reports_both_totals() {
        let report = MigrationReport {
            binary_version: 160,
            database_version: Some(160),
            embedded_count: 76,
            applied_before: 76,
            applied_now: Vec::new(),
            pending: Vec::new(),
            elapsed: Duration::from_millis(4),
        };
        assert_eq!(report.banner_line(), "applied 76 of 76");
        assert!(report.is_up_to_date());

        let fresh = MigrationReport {
            applied_before: 70,
            applied_now: vec![1, 2, 3, 4, 5, 6],
            ..report
        };
        assert_eq!(fresh.banner_line(), "applied 76 of 76 (6 new)");
        assert!(!fresh.is_up_to_date());
    }

    #[test]
    fn the_lock_key_is_the_one_the_ops_document_publishes() {
        // design-ops-security.md §6.1 names 0x7EA1_9111. Operators are told to
        // look for it in pg_locks when a migration appears stuck.
        assert_eq!(MIGRATION_LOCK_KEY, 2_124_517_649);
    }
}
