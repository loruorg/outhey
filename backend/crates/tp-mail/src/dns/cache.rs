//! A short-lived cache in front of the record fetchers.
//!
//! The deliverability checker runs on a schedule *and* on demand from the UI,
//! and a workspace with 200 sending domains would otherwise re-query the same
//! `_dmarc` names every time an operator opened a page. `moka`'s TTL cache is
//! enough: DNS has its own TTLs, and we deliberately do not honour them —
//! caching a record for its full TTL would mean an operator who just fixed
//! their SPF record waits an hour to be told so.

use std::time::Duration;

use moka::future::Cache;

use crate::dns::checker::DomainRecords;

/// The cache. Cheap to clone; one per process.
#[derive(Debug, Clone)]
pub struct RecordCache {
    inner: Cache<String, DomainRecords>,
}

impl RecordCache {
    /// Build a cache holding at most `capacity` domains for `ttl`.
    ///
    /// Five minutes is the shipping default: long enough that a dashboard
    /// refresh is free, short enough that "I fixed it, re-check" works.
    #[must_use]
    pub fn new(capacity: u64, ttl: Duration) -> Self {
        Self {
            inner: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        }
    }

    /// The shipping default: 4096 domains, five minutes.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(4096, Duration::from_mins(5))
    }

    /// Fetch from the cache, or run `load` and store the result.
    ///
    /// Errors are **not** cached. A resolver timeout that stuck for five
    /// minutes would make the "re-check now" button lie.
    pub async fn get_or_load<F, Fut>(&self, key: &str, load: F) -> crate::Result<DomainRecords>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = crate::Result<DomainRecords>>,
    {
        if let Some(hit) = self.inner.get(key).await {
            return Ok(hit);
        }
        let value = load().await?;
        self.inner.insert(key.to_owned(), value.clone()).await;
        Ok(value)
    }

    /// Drop a domain's entry, so the next read is fresh.
    pub async fn invalidate(&self, key: &str) {
        self.inner.invalidate(key).await;
    }

    /// Drop everything.
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }
}

impl Default for RecordCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}
