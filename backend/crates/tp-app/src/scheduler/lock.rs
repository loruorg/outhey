//! Session advisory locks — how a singleton stays a singleton across processes.
//!
//! Every periodic tick is idempotent *and* lock-guarded. Idempotent so that a
//! double run is survivable; lock-guarded so that it does not happen in the
//! first place. That is what makes `TP_SCHEDULER_ENABLED` a setting almost
//! nobody has to change: running three `run`-mode containers is safe, because
//! two of them lose the lock and skip (design-backend.md §5.5).
//!
//! # Why session-scoped and not transaction-scoped
//!
//! `pg_advisory_xact_lock` releases itself at `COMMIT`, which is strictly safer
//! and is the wrong tool here: the lock has to be held for the *duration of the
//! tick*, and a tick that runs for thirty seconds would need a transaction open
//! for thirty seconds. `idle_in_transaction_session_timeout` is 15 s in
//! [`tp_db::pool`], deliberately, so that would fail — and holding a transaction
//! open across a tick's own database work is the shape that causes the lock
//! pile-ups this is meant to prevent.
//!
//! So the lock is session-scoped, and the leak it invites is closed by
//! [`SessionLock`]'s `Drop`: a lock that was not released explicitly **detaches
//! its connection from the pool and closes it**, which makes the server release
//! every advisory lock on that session. A connection carrying a stale advisory
//! lock back into the pool would silently wedge one tick forever, and "forever"
//! is not an exaggeration — nothing else would ever be able to take it.

use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, PgPool, Postgres};
use tp_db::DbError;

/// The `classid` every outhey advisory lock is taken under.
///
/// A namespace, so an unrelated extension taking `objid = 1` cannot collide with
/// the campaign-planning tick.
pub const CLASSID: i32 = 4242;

/// A held session advisory lock.
///
/// The connection it was taken on is held for the lock's whole life, because a
/// session lock lives on its session and nowhere else.
#[derive(Debug)]
pub struct SessionLock {
    connection: Option<PoolConnection<Postgres>>,
    objid: i32,
    released: bool,
}

impl SessionLock {
    /// Take the lock, or find out somebody else has it.
    ///
    /// Never waits. A tick that cannot get its lock is a tick another process is
    /// already running, and waiting for it would only queue a duplicate run
    /// behind the real one.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn try_acquire(pool: &PgPool, objid: i32) -> Result<Option<Self>, DbError> {
        let mut connection = pool.acquire().await.map_err(DbError::from)?;
        let taken = sqlx::query_scalar::<_, bool>("select pg_try_advisory_lock($1, $2)")
            .bind(CLASSID)
            .bind(objid)
            .fetch_one(&mut *connection)
            .await
            .map_err(DbError::from)?;

        if !taken {
            metrics::counter!("outhey_scheduler_lock_contended_total").increment(1);
            return Ok(None);
        }
        Ok(Some(Self {
            connection: Some(connection),
            objid,
            released: false,
        }))
    }

    /// The lock's `objid`.
    #[must_use]
    pub const fn objid(&self) -> i32 {
        self.objid
    }

    /// The connection the lock is held on.
    ///
    /// Handed out so a caller can re-check its condition **on the same session**
    /// it holds the lock on. Anything the caller runs here is inside the lock;
    /// long work belongs on a different connection.
    ///
    /// # Errors
    ///
    /// [`DbError::Config`] if the lock has already been released, which is a
    /// programming error rather than a runtime condition.
    pub fn connection(&mut self) -> Result<&mut PgConnection, DbError> {
        match self.connection.as_mut() {
            Some(connection) => Ok(&mut **connection),
            None => Err(DbError::Config("the advisory lock was already released")),
        }
    }

    /// Release the lock and return the connection to the pool.
    ///
    /// `pg_advisory_unlock_all()` rather than a targeted unlock: it is the same
    /// round trip and it guarantees the connection goes back clean even if
    /// something else on this session took a lock and forgot it.
    ///
    /// # Errors
    ///
    /// Any database failure. The lock is still released — a failure here means
    /// the connection is broken, and a broken connection has no session left to
    /// hold a lock.
    pub async fn release(mut self) -> Result<(), DbError> {
        self.released = true;
        let Some(mut connection) = self.connection.take() else {
            return Ok(());
        };
        sqlx::query("select pg_advisory_unlock_all()")
            .execute(&mut *connection)
            .await
            .map_err(DbError::from)?;
        Ok(())
    }
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let Some(connection) = self.connection.take() else {
            return;
        };
        // `Drop` cannot await, so the lock cannot be released politely. Detach
        // the connection from the pool instead: dropping a detached
        // `PgConnection` closes the socket, and the server releases every
        // advisory lock held by a terminated session. The alternative — letting
        // the connection go back to the pool still holding the lock — would wedge
        // this tick permanently, with no error anywhere to say why.
        tracing::warn!(
            objid = self.objid,
            "an advisory lock was dropped without being released; its connection has been \
             closed so the server releases it. This is a bug in the caller."
        );
        metrics::counter!("outhey_scheduler_lock_leaked_total").increment(1);
        drop(connection.detach());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
            .expect("a lazy pool only fails on an unparsable DSN")
    }

    #[test]
    fn the_classid_namespaces_every_lock_this_product_takes() {
        // Shared with `tp_db::queue::inspect::ADVISORY_CLASSID`, which is what
        // `/queue/stats` counts. If they ever disagree the stat silently reads 0.
        assert_eq!(CLASSID, tp_db::queue::inspect::ADVISORY_CLASSID);
    }

    #[tokio::test]
    async fn a_lock_that_cannot_be_taken_is_an_error_and_not_a_silent_success() {
        // With no database in reach, `try_acquire` must fail rather than hand
        // back something that looks like a held lock.
        let error = SessionLock::try_acquire(&offline_pool(), 1)
            .await
            .expect_err("there is no database in reach");
        assert!(matches!(
            error,
            DbError::PoolTimeout { .. } | DbError::Unreachable { .. } | DbError::Sql(_)
        ));
    }

    #[tokio::test]
    async fn a_released_lock_refuses_to_hand_out_its_connection() {
        // Constructed without a connection, which is the state after `release`.
        let mut lock = SessionLock {
            connection: None,
            objid: 2,
            released: true,
        };
        assert!(lock.connection().is_err());
        assert_eq!(lock.objid(), 2);
    }
}
