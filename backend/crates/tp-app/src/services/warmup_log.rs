//! Reading the warmup evidence: the message log, and the pairing decisions.
//!
//! [`crate::services::warmup`] owns the engine — the ramp, the pairing planner,
//! rescue, readiness and the daily rollup. This module owns the *reads that let
//! an operator disbelieve it*: the individual `warmup_message` rows behind a
//! placement ratio, and the `warmup_pairing` rows behind the volume.
//!
//! # Why the window is mandatory
//!
//! `warmup_message` is range-partitioned monthly on `sent_at`. Every method
//! here converts a caller's `days` into an absolute lower bound from the
//! injected clock and passes it down as a predicate on the partition key, so a
//! log read touches the months it needs and no others. There is no "all time"
//! option, and that is a deliberate refusal rather than an omission: thirteen
//! months of a high-volume partitioned table is not a page.
//!
//! # `None` is not an empty page
//!
//! Every method returns `Option`, and `None` means *there is no such mailbox in
//! this workspace*. Returning an empty page instead would tell an operator that
//! warmup produced nothing, when what actually happened is that they pasted the
//! wrong id — and "warmup produced nothing" is a sentence that gets a mailbox
//! taken out of rotation.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_db::repo::mailbox as mailbox_repo;
use tp_db::repo::warmup_log as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::error::DomainError;
use tp_domain::ids::{MailboxId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;

/// The default window, in days, for both logs.
pub const DEFAULT_WINDOW_DAYS: i64 = 30;

/// The longest window either log will read.
///
/// Thirteen months of partitions are retained; 400 days is the whole of it. A
/// request for more is refused rather than silently truncated, because a
/// silently truncated window makes a mailbox look quieter than it was.
pub const MAX_WINDOW_DAYS: i64 = 400;

/// Reads over the warmup evidence tables.
#[derive(Debug, Clone)]
pub struct WarmupLogService {
    ctx: AppCtx,
}

impl WarmupLogService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Clamp a caller's requested window to what this instance retains.
    #[must_use]
    pub fn window_days(requested: Option<i64>) -> i64 {
        requested
            .unwrap_or(DEFAULT_WINDOW_DAYS)
            .clamp(1, MAX_WINDOW_DAYS)
    }

    /// A page of the warmup message log for one mailbox.
    ///
    /// `None` when the mailbox is not this workspace's — a `404`, never an
    /// empty page.
    pub async fn messages(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        days: i64,
        placement: Option<String>,
        direction: Option<repo::Direction>,
        after: Option<(DateTime<Utc>, Uuid)>,
        descending: bool,
        limit: i64,
    ) -> Result<Option<Vec<repo::MessageRow>>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        if mailbox_repo::find(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .is_none()
        {
            return Ok(None);
        }
        // The clock is injected: `Utc::now()` in shipping code would make this
        // window untestable and would drift from the rollup's own day boundary.
        let since = self.ctx.now() - Duration::days(Self::window_days(Some(days)));
        let filter = repo::MessageFilter {
            since,
            placement,
            direction,
        };
        let rows = repo::messages(
            &mut conn, workspace, mailbox, &filter, after, descending, limit,
        )
        .await
        .map_err(map_db("warmup"))?;
        Ok(Some(rows))
    }

    /// A page of pairing decisions for one mailbox.
    ///
    /// `None` when the mailbox is not this workspace's.
    pub async fn pairings(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        days: i64,
        direction: Option<repo::Direction>,
        after: Option<(NaiveDate, Uuid)>,
        descending: bool,
        limit: i64,
    ) -> Result<Option<Vec<repo::PairingRow>>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        if mailbox_repo::find(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .is_none()
        {
            return Ok(None);
        }
        let since = (self.ctx.now() - Duration::days(Self::window_days(Some(days)))).date_naive();
        let filter = repo::PairingFilter { since, direction };
        let rows = repo::pairings(
            &mut conn, workspace, mailbox, &filter, after, descending, limit,
        )
        .await
        .map_err(map_db("warmup"))?;
        Ok(Some(rows))
    }

    /// Does this mailbox exist in this workspace?
    ///
    /// Used by the analytics and readiness reads, which otherwise cannot tell
    /// "no warmup has happened yet" from "no such mailbox" — two answers an
    /// operator must never see conflated.
    pub async fn mailbox_exists(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<bool, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("mailbox"))?;
        Ok(mailbox_repo::find(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .is_some())
    }
}

/// Turn a persistence failure into a domain error without leaking SQL.
fn map_db(resource: &'static str) -> impl Fn(tp_db::DbError) -> DomainError {
    move |error| match error {
        tp_db::DbError::NotFound { .. } => {
            DomainError::whole_request("not_found", format!("no such {resource}"))
        }
        other => DomainError::whole_request("storage_failed", other.to_string()),
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn the_window_defaults_to_thirty_days() {
        assert_eq!(WarmupLogService::window_days(None), DEFAULT_WINDOW_DAYS);
    }

    #[test]
    fn the_window_is_bounded_by_what_is_retained() {
        assert_eq!(WarmupLogService::window_days(Some(9_999)), MAX_WINDOW_DAYS);
        assert_eq!(WarmupLogService::window_days(Some(0)), 1);
        assert_eq!(WarmupLogService::window_days(Some(-5)), 1);
        assert_eq!(WarmupLogService::window_days(Some(7)), 7);
    }
}
