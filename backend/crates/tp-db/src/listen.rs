//! `PgListener` to in-process broadcast fan-out.
//!
//! One connection per process listens on the queue channel and fans every
//! notification out to whatever is subscribed in-process. That is the shape the
//! connection budget in [`crate::pool`] accounts for with its `listener: 1`
//! term: fifty worker tasks share one listening connection, not fifty.
//!
//! # This is an optimisation, and it is allowed to fail
//!
//! `NOTIFY` is not delivered to a connection that was not listening at that
//! instant, and there is no replay. So a reconnect loses everything sent during
//! the gap, permanently and silently. Every consumer of this module must
//! therefore treat a wakeup as "check now, sooner than you would have" and never
//! as "there is work" — and must keep its own timer running so that "no wakeups
//! at all" is indistinguishable, in outcome, from a working listener.
//!
//! The reconnect loop below is written to that standard: it never surfaces an
//! error to a caller, it backs off rather than hammering a database that is
//! already unhappy, and its whole failure mode is added latency.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{Notify, broadcast};

/// One `NOTIFY`, as subscribers see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// The channel it arrived on.
    pub channel: String,
    /// The payload. For the queue channel this is the job kind and nothing else.
    pub payload: String,
}

/// How many notifications a slow subscriber may fall behind before it is told
/// it missed some.
///
/// A subscriber that lags gets `RecvError::Lagged`, which is *information*: it
/// means "poll now, you do not know what you missed". Silently dropping would
/// leave it waiting for a wakeup that already happened.
const CHANNEL_CAPACITY: usize = 256;

/// The floor and ceiling of the reconnect backoff.
const RECONNECT_FLOOR: Duration = Duration::from_millis(250);
const RECONNECT_CEILING: Duration = Duration::from_secs(30);

/// A process-wide listener with an in-process fan-out.
///
/// Cheap to clone; every clone shares the one connection and the one task.
#[derive(Debug, Clone)]
pub struct Listener {
    sender: broadcast::Sender<Notification>,
    stop: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    reconnects: Arc<AtomicU64>,
}

impl Listener {
    /// Start listening on `channels`.
    ///
    /// Returns immediately; the connection is established in the background, so
    /// a database that is not up yet delays wakeups rather than boot.
    #[must_use]
    pub fn spawn(pool: PgPool, channels: Vec<String>) -> Self {
        let (sender, _) = broadcast::channel(CHANNEL_CAPACITY);
        let listener = Self {
            sender: sender.clone(),
            stop: Arc::new(Notify::new()),
            stopped: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(false)),
            reconnects: Arc::new(AtomicU64::new(0)),
        };

        let task = listener.clone();
        tokio::spawn(async move {
            task.run(pool, channels).await;
        });
        listener
    }

    /// Subscribe to the fan-out.
    ///
    /// A subscriber created after a notification was sent does not see it —
    /// which is the same guarantee `NOTIFY` itself gives, so nothing here is
    /// weaker than what it wraps.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Notification> {
        self.sender.subscribe()
    }

    /// Is the listening connection up right now?
    ///
    /// For `/readyz?detail=1` and for the log line that tells an operator that
    /// their queue latency just became "one poll interval".
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// How many times the connection has been re-established.
    ///
    /// A climbing number with a healthy database means something is closing the
    /// connection — a pooler in transaction mode, most likely, which cannot
    /// support `LISTEN` at all.
    #[must_use]
    pub fn reconnects(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }

    /// Stop listening. Idempotent.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.stop.notify_waiters();
    }

    /// The connect-listen-forward loop, with reconnect.
    async fn run(self, pool: PgPool, channels: Vec<String>) {
        let mut backoff = RECONNECT_FLOOR;
        loop {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            match self.session(&pool, &channels).await {
                SessionEnd::Stopped => break,
                SessionEnd::Failed(error) => {
                    self.connected.store(false, Ordering::Relaxed);
                    // Debug on the first failures, because the common cause is
                    // "the database is still starting" and a warn there trains
                    // operators to ignore warns. It escalates below.
                    tracing::debug!(%error, "queue listener disconnected; reconnecting");
                    metrics::counter!("outhey_listener_reconnect_total").increment(1);
                    self.reconnects.fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        biased;
                        () = self.stop.notified() => break,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(RECONNECT_CEILING);
                    if backoff >= RECONNECT_CEILING {
                        tracing::warn!(
                            "the queue listener has been unable to hold a LISTEN connection for \
                             some time. Job pickup still works — the worker's poll is the \
                             correctness path — but latency is now one poll interval. A \
                             connection pooler in transaction mode cannot support LISTEN."
                        );
                    }
                }
            }
        }
        self.connected.store(false, Ordering::Relaxed);
        tracing::debug!("queue listener stopped");
    }

    /// One connected session: listen, then forward until something breaks.
    async fn session(&self, pool: &PgPool, channels: &[String]) -> SessionEnd {
        let mut listener = match PgListener::connect_with(pool).await {
            Ok(listener) => listener,
            Err(error) => return SessionEnd::Failed(error.to_string()),
        };
        // A dropped pool must not keep the listener alive believing all is well.
        listener.ignore_pool_close_event(false);

        for channel in channels {
            if let Err(error) = listener.listen(channel).await {
                return SessionEnd::Failed(error.to_string());
            }
        }
        self.connected.store(true, Ordering::Relaxed);
        tracing::debug!(?channels, "queue listener connected");

        loop {
            tokio::select! {
                biased;
                () = self.stop.notified() => return SessionEnd::Stopped,
                received = listener.recv() => match received {
                    Ok(notification) => {
                        metrics::counter!("outhey_listener_notification_total").increment(1);
                        // `send` fails only when nobody is subscribed, which is
                        // the normal state of a serve-only process. Dropping it
                        // is correct and is not an error.
                        let _ = self.sender.send(Notification {
                            channel: notification.channel().to_owned(),
                            payload: notification.payload().to_owned(),
                        });
                    }
                    Err(error) => return SessionEnd::Failed(error.to_string()),
                },
            }
        }
    }
}

/// Why a listening session ended.
enum SessionEnd {
    /// [`Listener::stop`] was called.
    Stopped,
    /// The connection broke; reconnect.
    Failed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
            .expect("a lazy pool only fails on an unparsable DSN")
    }

    #[tokio::test]
    async fn a_listener_that_cannot_connect_never_fails_its_caller() {
        // The property that matters: the queue is correct without this. A
        // database that is unreachable must produce a listener that keeps
        // trying and a process that keeps working.
        let listener = Listener::spawn(offline_pool(), vec!["tp_job".to_owned()]);
        let _subscriber = listener.subscribe();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!listener.is_connected());
        assert!(
            listener.reconnects() >= 1,
            "it should have tried and failed at least once by now"
        );
        listener.stop();
    }

    #[tokio::test]
    async fn stopping_is_idempotent_and_ends_the_task() {
        let listener = Listener::spawn(offline_pool(), vec!["tp_job".to_owned()]);
        listener.stop();
        listener.stop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!listener.is_connected());
    }

    #[tokio::test]
    async fn subscribers_share_one_connection_and_see_the_same_notifications() {
        // Exercised without a database by driving the fan-out directly: the
        // broadcast half is what every consumer depends on, and it must deliver
        // one send to every subscriber rather than round-robin.
        let (sender, _) = broadcast::channel(8);
        let listener = Listener {
            sender: sender.clone(),
            stop: Arc::new(Notify::new()),
            stopped: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(true)),
            reconnects: Arc::new(AtomicU64::new(0)),
        };
        let mut first = listener.subscribe();
        let mut second = listener.subscribe();

        let notification = Notification {
            channel: "tp_job".to_owned(),
            payload: "send.email".to_owned(),
        };
        sender.send(notification.clone()).expect("two subscribers");

        assert_eq!(first.recv().await.expect("delivered"), notification);
        assert_eq!(
            second.recv().await.expect("delivered"),
            notification,
            "a broadcast must reach every worker, not one of them"
        );
    }

    #[tokio::test]
    async fn a_subscriber_that_falls_behind_is_told_rather_than_silently_starved() {
        let (sender, _) = broadcast::channel(2);
        let mut subscriber = sender.subscribe();
        for index in 0..5 {
            let _ = sender.send(Notification {
                channel: "tp_job".to_owned(),
                payload: format!("kind.{index}"),
            });
        }
        let error = subscriber
            .recv()
            .await
            .expect_err("the subscriber is five behind a channel of two");
        assert!(
            matches!(error, broadcast::error::RecvError::Lagged(_)),
            "lag must be reported: a worker that missed a wakeup has to poll now"
        );
    }
}
