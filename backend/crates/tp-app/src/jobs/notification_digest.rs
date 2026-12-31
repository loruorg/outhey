//! The `notification_digest` tick: the thing that makes quiet hours a *delay*
//! rather than a discard.
//!
//! `0061_queue_scheduler_tick.sql` has seeded this row since the schema landed
//! and nothing answered to the name, so the scheduler postponed it every five
//! minutes forever — the same shape of defect `campaign_plan` was. It does two
//! things, and both of them are "somebody who should have been told, was not
//! told yet":
//!
//! 1. **Route incidents.** The protection evaluator opens an `incident` row and
//!    stops there; nothing in the evaluator knows how to reach a person. This
//!    tick finds incidents with no `notification_delivery` referencing them and
//!    runs them through [`NotificationService::notify`]. That is the seam
//!    `docs/self-host/runbook.md` had to admit was missing.
//! 2. **Flush digests.** Everything quiet hours held is a
//!    `suppressed_quiet_hours` row with `delivered_at is null`. When the window
//!    ends — or the person's cadence comes round — this tick sends one digest
//!    carrying the batch and stamps `delivered_at` on each item.
//!
//! # Why the status stays `suppressed_quiet_hours` after a digest carries it
//!
//! Rewriting it to `sent` would be tidier and would destroy the only evidence
//! that quiet hours ever applied. The pair `(status, delivered_at)` is the
//! whole account: *held at 23:30, carried at 07:00*. An operator asking "why
//! did I hear about this eight hours late" gets the answer from the row.
//!
//! # Why routing is on a tick and not inline in the evaluator
//!
//! The evaluator runs inside a transaction that pauses campaigns; opening an
//! SMTP connection or a webhook POST inside it would hold that transaction
//! across the network. The five-minute interval is the seeded one and is the
//! honest latency figure: an auto-pause is known about within five minutes, not
//! instantly.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tp_db::WorkspaceScope;
use tp_db::repo::{incident as incident_repo, notification as repo};
use tp_domain::ids::{UserId, WorkspaceId};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::notification::{
    DIGEST_MAX_ITEMS, EffectivePolicy, NotificationService, digest_is_due, digest_notification,
    incident_notification,
};

/// The `scheduler_tick.name` this handler serves.
///
/// Seeded in `0061_queue_scheduler_tick.sql` at objid 15, every 300 s. A name
/// that does not match a seeded row is never due, and the scheduler says
/// nothing about it.
pub const TICK_NAME: &str = "notification_digest";

/// How far back the incident sweep looks.
///
/// Bounded so a database restored from a week-old backup does not email every
/// incident in it. An incident older than this that nobody was told about is a
/// gap the delivery log still records; re-sending it a week late would be worse
/// than the silence.
pub const INCIDENT_WINDOW_HOURS: i64 = 24;

/// Incidents routed per tick.
///
/// A ceiling rather than a target: a tick that found 100 is a tick that will
/// find more in five minutes, and putting a whole outage's worth of alerts on
/// the wire at one instant is its own incident.
pub const INCIDENT_LIMIT: i64 = 100;

/// The sweep must look back a bounded, positive distance, and route a positive
/// number of incidents per tick.
///
/// Compile-time rather than a test: a zero or negative window silently routes
/// nothing at all, and the instance then looks healthy while every alert is
/// dropped. That failure must not be able to reach a build.
const _: () = assert!(
    INCIDENT_WINDOW_HOURS > 0 && INCIDENT_WINDOW_HOURS <= 24 * 7,
    "the incident sweep window must be positive and no wider than a week"
);
const _: () = assert!(INCIDENT_LIMIT > 0, "a zero incident limit routes nothing");

/// Digest batches flushed per tick.
pub const DIGEST_LIMIT: i64 = 200;

/// What one tick did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct DigestReport {
    /// Incidents found with nothing recorded against them.
    pub incidents_found: u32,
    /// Incidents this tick routed to somebody.
    pub incidents_notified: u32,
    /// (workspace, user) pairs with a held backlog.
    pub backlogs: u32,
    /// Digests actually sent.
    pub digests_sent: u32,
    /// Held items a digest carried.
    pub items_carried: u32,
    /// Backlogs left alone because the digest is not due yet.
    pub not_due: u32,
    /// Deliveries that failed. Each one is a row in the log with its error.
    pub failed: u32,
}

/// Route new incidents, then flush due digests.
///
/// # Errors
///
/// Any database failure. A **delivery** failure is not an error: it is a
/// `failed` row in `notification_delivery` with its reason, and a tick that
/// returned `Err` because one webhook was down would stop the other ninety-nine
/// notifications going out.
pub async fn run(ctx: &AppCtx) -> Result<DigestReport, TickError> {
    let mut report = DigestReport::default();
    route_incidents(ctx, &mut report).await?;
    flush_digests(ctx, &mut report).await?;
    if report.incidents_notified > 0 || report.digests_sent > 0 {
        // At info, and only when something happened: an operator correlating
        // "when was I told" wants to find this, and a line every five minutes
        // saying "nothing" trains people to filter the log.
        tracing::info!(
            incidents = report.incidents_notified,
            digests = report.digests_sent,
            items = report.items_carried,
            "notification digest tick delivered"
        );
    }
    Ok(report)
}

/// Find incidents nobody has been told about, and tell somebody.
async fn route_incidents(ctx: &AppCtx, report: &mut DigestReport) -> Result<(), TickError> {
    let now = ctx.now();
    let Some(since) = now.checked_sub_signed(chrono::Duration::hours(INCIDENT_WINDOW_HOURS)) else {
        return Err(TickError::new(
            "clock_out_of_range",
            "the incident window does not fit in the representable range",
        ));
    };

    let pending = {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await?;
        incident_repo::unnotified_since(&mut conn, since, INCIDENT_LIMIT).await?
    };
    report.incidents_found = u32::try_from(pending.len()).unwrap_or(u32::MAX);

    let service = NotificationService::new(ctx.clone());
    for (workspace_uuid, incident_uuid) in pending {
        let workspace = WorkspaceId::from_uuid(workspace_uuid);
        let scope = WorkspaceScope::system_for(workspace);
        let incident = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            incident_repo::get(
                &mut conn,
                workspace,
                tp_domain::ids::IncidentId::from_uuid(incident_uuid),
            )
            .await?
        };

        match service
            .notify(workspace, &incident_notification(&incident))
            .await
        {
            Ok(outcome) => {
                report.incidents_notified = report.incidents_notified.saturating_add(1);
                report.failed = report.failed.saturating_add(outcome.failed);
            }
            Err(error) => {
                // One workspace's misconfiguration must not stop the rest being
                // told. Logged at warn with the incident named, so it is
                // findable, and counted so the tick's own report shows it.
                report.failed = report.failed.saturating_add(1);
                tracing::warn!(
                    %error,
                    incident = %incident_uuid,
                    workspace = %workspace_uuid,
                    "could not route an incident notification"
                );
            }
        }
    }
    Ok(())
}

/// Send one digest per (workspace, user) whose batch is due.
async fn flush_digests(ctx: &AppCtx, report: &mut DigestReport) -> Result<(), TickError> {
    let now = ctx.now();
    let backlogs = {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await?;
        repo::pending_digests(&mut conn, DIGEST_LIMIT).await?
    };
    report.backlogs = u32::try_from(backlogs.len()).unwrap_or(u32::MAX);

    let service = NotificationService::new(ctx.clone());
    for backlog in backlogs {
        let workspace = WorkspaceId::from_uuid(backlog.workspace_id);
        let user = UserId::from_uuid(backlog.user_id);
        let scope = WorkspaceScope::system_for(workspace);

        let Some(policy) = resolve_policy(ctx, &scope, workspace, user).await? else {
            // The member left the workspace while their backlog sat. Nothing to
            // deliver to, and leaving the rows held forever would make the tick
            // re-read them every five minutes for the life of the instance.
            let mut tx = scope.begin(ctx.pool()).await?;
            let held = repo::held_for(&mut tx, workspace, user, DIGEST_MAX_ITEMS).await?;
            let ids: Vec<uuid::Uuid> = held.iter().map(|row| row.id).collect();
            repo::mark_carried(&mut tx, workspace, &ids, now).await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            continue;
        };

        if !digest_is_due(&policy, backlog.oldest_at, now) {
            report.not_due = report.not_due.saturating_add(1);
            continue;
        }

        let held = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            repo::held_for(&mut conn, workspace, user, DIGEST_MAX_ITEMS).await?
        };
        if held.is_empty() {
            continue;
        }

        let digest = digest_notification(&held, now);
        match service.notify(workspace, &digest).await {
            Ok(outcome) => {
                report.failed = report.failed.saturating_add(outcome.failed);
                // The items are stamped whatever the transport did. A digest
                // that failed to send is a `failed` row in the log with its
                // reason; leaving the batch held would mean re-sending the same
                // failing digest every five minutes forever.
                let ids: Vec<uuid::Uuid> = held.iter().map(|row| row.id).collect();
                let mut tx = scope.begin(ctx.pool()).await?;
                let carried = repo::mark_carried(&mut tx, workspace, &ids, now).await?;
                tx.commit().await.map_err(tp_db::DbError::from)?;
                report.digests_sent = report.digests_sent.saturating_add(1);
                report.items_carried = report
                    .items_carried
                    .saturating_add(u32::try_from(carried).unwrap_or(u32::MAX));
            }
            Err(error) => {
                report.failed = report.failed.saturating_add(1);
                tracing::warn!(
                    %error,
                    workspace = %backlog.workspace_id,
                    user = %backlog.user_id,
                    held = backlog.held,
                    severity = %backlog.max_severity,
                    "could not send a notification digest; the batch stays held"
                );
            }
        }
    }
    Ok(())
}

/// The effective policy for one member, or `None` if they are no longer one.
async fn resolve_policy(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    user: UserId,
) -> Result<Option<EffectivePolicy>, TickError> {
    let mut conn = scope.acquire(ctx.pool()).await?;
    let rows = repo::recipients(&mut conn, workspace).await?;
    Ok(rows
        .iter()
        .find(|row| row.user_id == user.as_uuid())
        .map(EffectivePolicy::resolve))
}

/// The `notification_digest` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotificationDigestTick;

#[async_trait]
impl TickHandler for NotificationDigestTick {
    fn name(&self) -> &'static str {
        TICK_NAME
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = run(ctx).await?;
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The tick, ready to register.
#[must_use]
pub fn tick() -> Arc<dyn TickHandler> {
    Arc::new(NotificationDigestTick)
}

/// How stale a backlog is, in whole minutes.
///
/// Exposed so the operational surface can say "held for 41 minutes" without
/// each caller re-deriving it and one of them getting the sign wrong.
#[must_use]
pub fn held_minutes(oldest: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    now.signed_duration_since(oldest).num_minutes().max(0)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("a literal timestamp")
            .with_timezone(&Utc)
    }

    #[test]
    fn the_tick_name_matches_the_seeded_scheduler_row() {
        // `0061_queue_scheduler_tick.sql` seeds `notification_digest` at objid
        // 15, every 300 s. A handler whose name does not match a seeded row is
        // never due, and the scheduler postpones it without a word — which is
        // exactly the state this file ends.
        assert_eq!(TICK_NAME, "notification_digest");
        assert_eq!(NotificationDigestTick.name(), TICK_NAME);
    }

    #[test]
    fn a_tick_that_found_nothing_reports_zeroes_rather_than_silence() {
        let json = serde_json::to_value(DigestReport::default()).expect("serialises");
        assert_eq!(json["incidents_found"], 0);
        assert_eq!(json["digests_sent"], 0);
        assert_eq!(json["items_carried"], 0);
        assert_eq!(json["failed"], 0);
    }

    #[test]
    fn the_incident_window_is_bounded_and_the_limits_are_positive() {
        // An unbounded sweep on a restored backup would email a week of
        // incidents at once; a zero limit would make the tick a no-op that
        // looks healthy.
        const {
            assert!(INCIDENT_WINDOW_HOURS > 0 && INCIDENT_WINDOW_HOURS <= 24 * 7);
            assert!(INCIDENT_LIMIT > 0);
            assert!(DIGEST_LIMIT > 0);
        }
    }

    #[test]
    fn held_minutes_never_goes_negative() {
        // Clock skew between the writer and the reader must not render as
        // "held for -3 minutes" on an operator's screen.
        assert_eq!(
            held_minutes(at("2026-08-07T09:00:00Z"), at("2026-08-07T09:41:00Z")),
            41
        );
        assert_eq!(
            held_minutes(at("2026-08-07T09:41:00Z"), at("2026-08-07T09:00:00Z")),
            0
        );
    }

    #[test]
    fn the_report_is_serializable_and_names_every_outcome() {
        let report = DigestReport {
            incidents_found: 3,
            incidents_notified: 2,
            backlogs: 4,
            digests_sent: 3,
            items_carried: 17,
            not_due: 1,
            failed: 1,
        };
        let json = serde_json::to_value(report).expect("serialises");
        // `found` above `notified` is the honest shape: one incident could not
        // be routed and the report says so rather than reporting only successes.
        assert_eq!(json["incidents_found"], 3);
        assert_eq!(json["incidents_notified"], 2);
        assert_eq!(json["not_due"], 1);
        assert_eq!(json["failed"], 1);
    }
}
