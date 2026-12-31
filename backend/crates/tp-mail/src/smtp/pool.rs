//! Connection reuse, with a per-host ceiling.
//!
//! Two different problems, deliberately solved by two different mechanisms:
//!
//! * **Reuse.** Opening a TLS session and authenticating costs three round
//!   trips and an RSA operation. At a few hundred sends a minute across a
//!   handful of providers, doing that per message is most of the wall time.
//!   [`SmtpPool::take`] hands back an idle session when there is one.
//! * **Concurrency.** Gmail and Outlook both throttle on *simultaneous*
//!   connections from one client, and the penalty is a `421` that looks like a
//!   reputation problem. A semaphore per host caps us below the limit
//!   (research-deliverability.md §5.2 `[VENDOR]`).
//!
//! Idle sessions are checked with `NOOP` before reuse, because a server that
//! dropped the session while it sat in the pool answers nothing, and finding
//! that out during `DATA` costs a message.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::error::{MailError, Result};
use crate::smtp::transport::SmtpConnection;

/// How many simultaneous connections one host may have, and how long an idle
/// session may sit before it is dropped.
#[derive(Debug, Clone, Copy)]
pub struct PoolLimits {
    /// Simultaneous connections per host key.
    pub per_host: usize,
    /// Idle sessions retained per host key.
    pub idle_per_host: usize,
    /// How long an idle session is considered reusable.
    ///
    /// Ninety seconds: comfortably inside every provider's idle timeout, and
    /// long enough to cover the gap between two sends in the same campaign.
    pub idle_ttl: Duration,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            per_host: 4,
            idle_per_host: 4,
            idle_ttl: Duration::from_secs(90),
        }
    }
}

struct Idle {
    connection: SmtpConnection,
    since: Instant,
}

/// The pool. Cheap to clone; one per process.
#[derive(Clone)]
pub struct SmtpPool {
    limits: PoolLimits,
    slots: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    idle: Arc<Mutex<HashMap<String, Vec<Idle>>>>,
}

impl std::fmt::Debug for SmtpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpPool")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl SmtpPool {
    /// Build a pool.
    #[must_use]
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            limits,
            slots: Arc::new(Mutex::new(HashMap::new())),
            idle: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The limits in force.
    #[must_use]
    pub const fn limits(&self) -> PoolLimits {
        self.limits
    }

    /// Wait for a slot on `key`.
    ///
    /// The returned permit must be held for as long as the connection is in
    /// use; dropping it frees the slot. `wait` bounds how long we are willing
    /// to queue — a worker blocked forever on a saturated host is a worker not
    /// draining the rest of the queue.
    pub async fn acquire(&self, key: &str, wait: Duration) -> Result<OwnedSemaphorePermit> {
        let semaphore = {
            let mut slots = self.slots.lock().await;
            Arc::clone(
                slots
                    .entry(key.to_owned())
                    .or_insert_with(|| Arc::new(Semaphore::new(self.limits.per_host))),
            )
        };
        match tokio::time::timeout(wait, semaphore.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(MailError::Smtp("connection pool is closed".into())),
            Err(_) => Err(MailError::Timeout(wait)),
        }
    }

    /// Take an idle session for `key`, if one is still usable.
    ///
    /// Expired entries are dropped rather than returned, and each candidate is
    /// probed with `NOOP`. Returns `None` when the caller should open a fresh
    /// connection.
    pub async fn take(&self, key: &str) -> Option<SmtpConnection> {
        let candidates = {
            let mut idle = self.idle.lock().await;
            let entry = idle.get_mut(key)?;
            let now = Instant::now();
            entry.retain(|slot| now.duration_since(slot.since) < self.limits.idle_ttl);
            std::mem::take(entry)
        };

        let mut survivors = Vec::new();
        let mut chosen = None;
        for slot in candidates {
            if chosen.is_some() {
                survivors.push(slot);
                continue;
            }
            let mut connection = slot.connection;
            if connection.is_alive().await {
                chosen = Some(connection);
            }
            // A dead connection is simply dropped: `lettre` closes the socket.
        }
        if !survivors.is_empty() {
            let mut idle = self.idle.lock().await;
            idle.entry(key.to_owned()).or_default().extend(survivors);
        }
        chosen
    }

    /// Return a session to the pool.
    ///
    /// Over-capacity connections are dropped rather than queued: holding more
    /// idle sockets than the ceiling is exactly the behaviour the per-host cap
    /// exists to prevent.
    pub async fn put(&self, key: &str, connection: SmtpConnection) {
        let mut idle = self.idle.lock().await;
        let entry = idle.entry(key.to_owned()).or_default();
        if entry.len() >= self.limits.idle_per_host {
            return;
        }
        entry.push(Idle {
            connection,
            since: Instant::now(),
        });
    }

    /// Drop every idle session for `key` — used when credentials change or a
    /// mailbox is paused.
    pub async fn evict(&self, key: &str) {
        let mut idle = self.idle.lock().await;
        idle.remove(key);
    }

    /// Drop every idle session everywhere. Called on shutdown.
    pub async fn clear(&self) {
        let mut idle = self.idle.lock().await;
        idle.clear();
    }

    /// How many idle sessions are held for `key`. For metrics and tests.
    pub async fn idle_count(&self, key: &str) -> usize {
        self.idle.lock().await.get(key).map_or(0, Vec::len)
    }
}

impl Default for SmtpPool {
    fn default() -> Self {
        Self::new(PoolLimits::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn per_host_slots_are_capped_and_released() {
        let pool = SmtpPool::new(PoolLimits {
            per_host: 2,
            ..PoolLimits::default()
        });
        let first = pool
            .acquire("smtp.example.com:587", Duration::from_secs(1))
            .await;
        let second = pool
            .acquire("smtp.example.com:587", Duration::from_secs(1))
            .await;
        assert!(first.is_ok() && second.is_ok());

        let third = pool
            .acquire("smtp.example.com:587", Duration::from_millis(50))
            .await;
        assert!(
            matches!(third, Err(MailError::Timeout(_))),
            "the third simultaneous connection must wait, not proceed"
        );

        drop(first);
        let _reused = pool
            .acquire("smtp.example.com:587", Duration::from_secs(1))
            .await
            .expect("a released slot must be reusable");
    }

    #[tokio::test]
    async fn hosts_do_not_share_a_ceiling() {
        let pool = SmtpPool::new(PoolLimits {
            per_host: 1,
            ..PoolLimits::default()
        });
        let _gmail = pool
            .acquire("smtp.gmail.com:587", Duration::from_secs(1))
            .await;
        let _other = pool
            .acquire("smtp.office365.com:587", Duration::from_millis(50))
            .await
            .expect("a different provider must have its own budget");
    }

    #[tokio::test]
    async fn taking_from_an_empty_pool_is_none() {
        let pool = SmtpPool::default();
        assert!(pool.take("nothing.example.com:587").await.is_none());
        assert_eq!(pool.idle_count("nothing.example.com:587").await, 0);
    }
}
