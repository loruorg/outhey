//! `LISTEN`/`NOTIFY` wakeup; the jittered poll remains the correctness path.
//!
//! # Read this before treating a `NOTIFY` as delivery
//!
//! `NOTIFY` is **not** delivered to a connection that was not listening at that
//! instant. There is no buffer, no replay and no acknowledgement. A listener
//! that is reconnecting — after a Postgres restart, a network blip, a failover —
//! misses every notification sent during the gap, and nothing anywhere reports
//! that it did.
//!
//! So this module is a latency optimisation and nothing else. The worker's
//! jittered poll ([`crate::queue::backoff::jittered`]) is what makes the queue
//! correct, and it must remain sufficient on its own: if every `NOTIFY` in the
//! system were dropped, the only observable difference would be that a job due
//! now waits up to one poll interval instead of a millisecond.
//!
//! The consequence for the code is a rule: **nothing may be conditional on
//! having received a notification.** A wakeup shortens a sleep. It never decides
//! that there is work, and its absence never decides that there is not.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;

use crate::error::DbError;

/// The channel workers listen on. The payload is the job kind and nothing else:
/// `NOTIFY` payloads are capped at 8000 bytes and there is nothing to gain from
/// carrying more, because the listener has to query anyway.
pub const JOB_CHANNEL: &str = "tp_job";

/// How close to due a job must be for its enqueue to be worth a wakeup.
///
/// Future-dated jobs are the polling loop's business; waking the fleet for a
/// send scheduled in four hours is pure noise.
const IMMEDIACY_WINDOW: chrono::TimeDelta = chrono::TimeDelta::seconds(1);

/// Tell any listening worker that a job of `kind` is ready.
///
/// **Call this after `COMMIT`, never inside the transaction.** A notification
/// sent inside a transaction is delivered at commit, which sounds equivalent and
/// is not: the enqueuing transaction may still roll back, and a worker woken by
/// a notification for a row that never existed burns a claim query. Emitting it
/// from the caller after commit also keeps it out of a trigger, where it would
/// fire on every write path including the ones that must stay cheap.
///
/// A failure here is logged at debug and swallowed by [`wake`]; it costs at most
/// one poll interval of latency.
///
/// # Errors
///
/// Any database failure.
pub async fn notify_kind<'e, E>(executor: E, kind: &str) -> Result<(), DbError>
where
    E: PgExecutor<'e>,
{
    sqlx::query("select pg_notify($1, $2)")
        .bind(JOB_CHANNEL)
        .bind(kind)
        .execute(executor)
        .await?;
    Ok(())
}

/// Should this enqueue produce a wakeup at all?
///
/// Only a genuinely new row that is due now: a deduplicated enqueue changed
/// nothing a worker can act on, and a future-dated one is the poll's job.
#[must_use]
pub fn is_worth_waking(inserted: bool, run_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    inserted && run_at <= now + IMMEDIACY_WINDOW
}

/// Fire-and-forget wakeup, with the "is it worth it" rule applied.
///
/// Returns whether a notification was actually sent, which is what the unit
/// tests assert and what the metric counts. Errors are logged and dropped on
/// purpose — see the module docs.
pub async fn wake<'e, E>(
    executor: E,
    kind: &str,
    inserted: bool,
    run_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool
where
    E: PgExecutor<'e>,
{
    if !is_worth_waking(inserted, run_at, now) {
        return false;
    }
    match notify_kind(executor, kind).await {
        Ok(()) => {
            metrics::counter!("outhey_queue_notify_total", "kind" => kind.to_owned()).increment(1);
            true
        }
        Err(error) => {
            // Debug, not warn: this is an optimisation failing, and the poll
            // has already covered the correctness case. A warn here would train
            // operators to ignore warns.
            tracing::debug!(%error, kind, "queue wakeup NOTIFY failed; the poll will cover it");
            metrics::counter!("outhey_queue_notify_failed_total").increment(1);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-08-05T12:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    #[test]
    fn a_deduplicated_enqueue_wakes_nobody() {
        assert!(
            !is_worth_waking(false, now(), now()),
            "nothing changed, so there is nothing for a worker to find"
        );
    }

    #[test]
    fn a_future_dated_job_is_the_polls_business() {
        assert!(!is_worth_waking(
            true,
            now() + chrono::Duration::hours(4),
            now()
        ));
        assert!(!is_worth_waking(
            true,
            now() + chrono::Duration::seconds(30),
            now()
        ));
    }

    #[test]
    fn a_job_due_now_or_within_a_second_wakes_the_fleet() {
        assert!(is_worth_waking(true, now(), now()));
        assert!(is_worth_waking(
            true,
            now() - chrono::Duration::hours(1),
            now()
        ));
        assert!(is_worth_waking(
            true,
            now() + chrono::Duration::milliseconds(900),
            now()
        ));
    }

    #[tokio::test]
    async fn a_wakeup_that_cannot_reach_the_database_is_swallowed() {
        // The pool points at a port nothing listens on. The property under test
        // is that a failed NOTIFY never propagates: the queue is still correct,
        // the job is still there, and the poll will find it.
        let pool = crate::queue::testing::offline_pool();
        let woke = wake(&pool, "send.email", true, now(), now()).await;
        assert!(
            !woke,
            "it could not send, and it said so instead of failing"
        );
    }

    #[tokio::test]
    async fn a_wakeup_that_is_not_worth_sending_never_touches_the_database() {
        let pool = crate::queue::testing::offline_pool();
        // If this reached the database it would take the 50 ms acquire timeout
        // and still return false; what it must do is return immediately.
        let started = std::time::Instant::now();
        let woke = wake(&pool, "send.email", false, now(), now()).await;
        assert!(!woke);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(40),
            "the decision must be made before the connection is acquired"
        );
    }
}
