//! The `mailbox_allowance` scheduler tick — the producer that makes the warmup
//! ramp move.
//!
//! # The gap this closes
//!
//! [`MailboxService::recompute_allowance`] is a complete implementation of one
//! day's allowance: it reads the mailbox's ceiling, its accrued ramp days and
//! its rotation penalty, runs [`crate::services::mailbox::ramp::allowance`] and
//! stores the result. **Nothing called it.** Its only writer,
//! `tp_db::repo::mailbox::upsert_allowance`, therefore never ran, so
//! `mailbox_allowance` was empty on every instance that has ever existed, and
//! everything downstream read the empty table as a fact about the world:
//!
//! * `accrued_ramp_days` counts rows `where accrued`, so it returned `0` for
//!   every mailbox for ever, and `ramp_day` is that count floored at `1`. Every
//!   mailbox sat on ramp day 1 permanently.
//! * the `days_warming` readiness gate (`services::warmup::readiness`) counts
//!   the same rows against a `{"required": 14}` threshold, so it read `0 of 14`
//!   and could never clear — a mailbox could never become "ready for
//!   campaigns".
//! * the capacity planner's "the ramp each mailbox is **actually** on"
//!   (`services::capacity::SQL_RAMP_SHAPES`) found no row for anybody, so every
//!   projection fell back to the policy default shape and reported itself as
//!   such.
//!
//! # What this tick does not do
//!
//! **It does not gate sending, because the ramp never did.** The send path's
//! ceiling is `mailbox.daily_campaign_limit`, read directly by
//! `jobs::send_email::mailbox_daily_limit` and spent by
//! `repo::scheduled_send::reserve_mailbox_day`; `repo::mailbox::allowance` —
//! the per-day read of this table — has no caller at all. So an empty
//! `mailbox_allowance` never throttled a campaign, and filling it does not
//! change one byte of what the sender will send. What it changes is that the
//! ramp, the readiness gate and the capacity projection stop describing an
//! intent the system never carried out.
//!
//! Making the ramp *bind* the sender is a separate and much larger decision —
//! it would make campaigns deliver less than their configured limit — and it is
//! deliberately not taken here.
//!
//! # Why a tick, and why hourly
//!
//! A ramp day accrues on a day the mailbox **sent**, not on a day that merely
//! elapsed (design-ux-flows §2.5.2), so the natural trigger looks like the send
//! path. It is not, for two reasons. An *idle* day has to be recorded too — the
//! row is the audit trail that the day was examined and found empty — and no
//! send path fires on a day with no sends. And the allowance depends on inputs
//! that move without a send: the rotation penalty multiplier, the mailbox's
//! ceiling, whether warmup is enabled. Only something that runs on the calendar
//! sees both.
//!
//! Hourly rather than daily because the day's row should reflect the day as it
//! happens — an operator looking at the panel at noon wants today's row to say
//! today accrued, not to wait for a midnight sweep — and because a workspace's
//! day rolls over in *its own* timezone, so an instance serving several zones
//! has no single midnight to sweep at. [`recompute_allowance`] is idempotent
//! within a day, so the repetition costs one upsert per mailbox per hour and
//! cannot inflate a ramp.
//!
//! [`MailboxService::recompute_allowance`]: crate::services::mailbox::MailboxService::recompute_allowance
//! [`recompute_allowance`]: crate::services::mailbox::MailboxService::recompute_allowance

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use tp_db::WorkspaceScope;
use tp_db::repo::sweep::MailboxPosition;
use tp_domain::ids::{MailboxId, WorkspaceId};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::mailbox::MailboxService;

/// The `scheduler_tick.name` this tick serves.
///
/// Seeded by `0204_mailbox_allowance_tick.sql` rather than by `0061`, which
/// shipped long before this table existed. The name is asserted in both
/// directions in `backend/src/cli/worker.rs`: a seeded row with no handler is
/// postponed unread once an interval for ever, which is exactly how
/// `campaign_plan` stayed invisible.
pub const TICK_NAME: &str = "mailbox_allowance";

/// Mailboxes recomputed per tick, across every workspace.
///
/// Each one is a short transaction of four reads and one upsert, so this bounds
/// the sweep rather than the work. An estate larger than this is picked up on
/// the next tick and never falls behind silently, because
/// [`AllowancePlanReport::more_to_come`] says so and [`AllowanceTick::run`] logs it.
pub const MAILBOXES_PER_TICK: usize = 5_000;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. This is the one sweep that cannot take
/// [`tp_db::repo::sweep::next_page`] — it needs each workspace's `timezone`
/// alongside its id, and the shared page returns identifiers only — so it keeps
/// [`SQL_WORKSPACES`] and drives the same cursor by hand through
/// [`tp_db::repo::sweep::cursor`] and [`tp_db::repo::sweep::advance`]. The
/// keyset predicate is in the statement, and
/// `tests/sweep_rotation.rs::every_sweep_that_reads_its_own_workspace_page_carries_the_cursor`
/// is what stops it drifting back.
///
/// The page it replaces was `10_000` — the eighth definition of the constant and
/// the third distinct value. It is now the shared
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`]; halving it costs nothing here
/// because [`MAILBOXES_PER_TICK`] stopped the pass at 5 000 mailboxes long
/// before the workspace page ran out, and with the cursor an estate larger than
/// one page is covered by the next tick instead of never.
pub const SWEEP: tp_db::repo::sweep::SweepName = "mailbox_allowance";

/// Every live workspace and the zone its day rolls over in.
///
/// `workspace` is the one table in this sweep with a `tp_is_system()` policy
/// arm (`workspace_system_read`, 0001), which is what lets the scan run
/// unscoped; every table after this one is read under
/// [`WorkspaceScope::system_for`], whose `app.workspace_id` satisfies the
/// ordinary tenant policy. A deleted or suspended workspace is skipped — its
/// mailboxes cannot send, so every day would be idle, and writing rows for it
/// would be noise an operator has to explain.
pub const SQL_WORKSPACES: &str = "select id, timezone from workspace \
      where deleted_at is null and suspended_at is null \
        and ($2::uuid is null or id > $2) \
      order by id limit $1";

/// Every mailbox whose ramp is live, and what warmup reserves off its top.
///
/// `status = 'active'` rather than the sender's `sendable` predicate on
/// purpose: a mailbox that is warming but not yet `enabled_for_campaigns` is
/// precisely the mailbox whose ramp days matter, and excluding it would freeze
/// the readiness gate for exactly the accounts the gate exists to release.
///
/// The reservation is `warmup_setting.daily_limit` only while warmup is
/// enabled. A disabled mailbox reserves nothing, so its whole effective
/// allowance is a campaign allowance.
pub const SQL_MAILBOXES: &str = "select m.id, \
            case when coalesce(w.enabled, false) then coalesce(w.daily_limit, 0) else 0 end \
              as warmup_reserved \
       from mailbox m \
       left join warmup_setting w \
              on w.mailbox_id = m.id and w.workspace_id = m.workspace_id \
      where m.workspace_id = $1 and m.deleted_at is null \
        and m.status = 'active' and m.retired_at is null \
        and ($3::uuid is null or m.id > $3) \
      order by m.id limit $2";

/// Every query this tick runs, for the schema-drift test.
pub const SQL_ALL: [&str; 2] = [SQL_WORKSPACES, SQL_MAILBOXES];

/// What one sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct AllowancePlanReport {
    /// Workspaces visited.
    pub workspaces: usize,
    /// Mailboxes whose allowance row was written.
    pub mailboxes: usize,
    /// How many of those days accrued a ramp day.
    ///
    /// Reported because it is the number that answers "is the ramp moving".
    /// A sweep that writes ten thousand rows of which zero accrued is a healthy
    /// tick over an estate that is not sending, and the two are worth telling
    /// apart at a glance.
    pub accrued: usize,
    /// Mailboxes whose recompute failed and were skipped.
    ///
    /// One mailbox's failure does not abort the sweep — a single unreadable row
    /// must not stop every other mailbox's ramp — but it is never silent.
    pub failed: usize,
    /// Whether this pass left work for the next tick — either the estate is
    /// larger than one page, or [`MAILBOXES_PER_TICK`] cut the page short.
    ///
    /// Renamed from `truncated`: with the cursor in `workspace_sweep_cursor`
    /// nothing is dropped, so "truncated" was the wrong word for it.
    pub more_to_come: bool,
}

/// One workspace, as read.
#[derive(Debug, Clone, sqlx::FromRow)]
struct WorkspaceRow {
    id: WorkspaceId,
    timezone: String,
}

/// One mailbox, as read.
#[derive(Debug, Clone, sqlx::FromRow)]
struct MailboxRow {
    id: MailboxId,
    warmup_reserved: i32,
}

/// The workspace's own calendar day.
///
/// An unknown zone falls back to UTC rather than failing the sweep, matching
/// `services::capacity::local_today`: a row computed a day out is a smaller
/// harm than no row at all, and the zone is stored on `mailbox_daily` beside
/// the counters so the fallback is visible after the fact.
fn local_today(now: DateTime<Utc>, timezone: &str) -> NaiveDate {
    timezone.parse::<chrono_tz::Tz>().map_or_else(
        |_| now.date_naive(),
        |zone| now.with_timezone(&zone).date_naive(),
    )
}

/// Recompute today's allowance for every live mailbox on the instance.
///
/// # Errors
///
/// A failure to enumerate workspaces or mailboxes, which means the sweep could
/// not run. An individual mailbox's failure is counted in
/// [`AllowancePlanReport::failed`] and does not abort the pass: the next tick
/// retries it an hour later, and one poisoned row must not freeze every other
/// mailbox's ramp.
pub async fn plan(ctx: &AppCtx) -> Result<AllowancePlanReport, TickError> {
    let now = ctx.now();

    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await?;
    let resume = MailboxPosition::load(&mut conn, SWEEP).await?;
    let after = tp_db::repo::sweep::cursor(&mut conn, SWEEP).await?;
    let mut workspaces = sqlx::query_as::<_, WorkspaceRow>(SQL_WORKSPACES)
        .bind(tp_db::repo::sweep::WORKSPACES_PER_SWEEP)
        .bind(after.map(|id| id.as_uuid()))
        .fetch_all(&mut *conn)
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    if workspaces.is_empty() && after.is_some() {
        // The cursor is past the newest workspace: wrap here rather than spend
        // a whole hourly tick discovering that the rotation ended.
        workspaces = sqlx::query_as::<_, WorkspaceRow>(SQL_WORKSPACES)
            .bind(tp_db::repo::sweep::WORKSPACES_PER_SWEEP)
            .bind(Option::<uuid::Uuid>::None)
            .fetch_all(&mut *conn)
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
    }
    drop(conn);

    let service = MailboxService::new(ctx.clone());
    let mut report = AllowancePlanReport::default();
    // A full page means there is more estate behind it, which the cursor picks
    // up next tick. A short one means this pass reached the newest workspace.
    let page_filled = i64::try_from(workspaces.len()).unwrap_or(i64::MAX)
        >= tp_db::repo::sweep::WORKSPACES_PER_SWEEP;
    report.more_to_come = page_filled;
    // The last workspace of the page, captured before the loop consumes it. The
    // rotation may only wrap when the pass reached *this* workspace: a page that
    // was cut short by the mailbox budget has a tail that has not been visited,
    // and wrapping over it would starve the newest workspaces on any instance
    // where the budget runs out before the page does — the same defect as the
    // missing cursor, one level down.
    let last_of_page = workspaces.last().map(|row| row.id);
    let mut last_completed = None;
    let mut partial = None;
    // Attempts, not successes. Spending the budget only on mailboxes that
    // succeeded would let an estate where every recompute fails walk the whole
    // instance on every tick, which is the one case where the ceiling matters
    // most.
    let mut attempted: usize = 0;

    for workspace in workspaces {
        let budget = MAILBOXES_PER_TICK.saturating_sub(attempted);
        if budget == 0 {
            report.more_to_come = true;
            break;
        }
        report.workspaces = report.workspaces.saturating_add(1);

        let on_date = local_today(now, &workspace.timezone);
        let scope = WorkspaceScope::system_for(workspace.id);

        let mut conn = scope.acquire(ctx.pool()).await?;
        let mut mailboxes = sqlx::query_as::<_, MailboxRow>(SQL_MAILBOXES)
            .bind(workspace.id.as_uuid())
            .bind(i64::try_from(budget + 1).unwrap_or(i64::MAX))
            .bind(resume.and_then(|position| position.after(workspace.id)))
            .fetch_all(&mut *conn)
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        drop(conn);

        partial = MailboxPosition::trim(workspace.id, &mut mailboxes, budget, |row| row.id);
        attempted = attempted.saturating_add(mailboxes.len());

        for mailbox in mailboxes {
            let reserved = u32::try_from(mailbox.warmup_reserved).unwrap_or(0);
            // `domain_ceiling` is `None`: nothing in the schema records a
            // per-mailbox sending-domain ceiling. The capacity planner derives
            // an *observed* one from `campaign_policy.per_domain_daily_limit`,
            // but that is a property of a campaign rather than of the mailbox's
            // day, and quoting it here would attribute one campaign's setting
            // to every mailbox on the domain.
            match service
                .recompute_allowance(&scope, workspace.id, mailbox.id, on_date, None, reserved)
                .await
            {
                Ok(decision) => {
                    report.mailboxes = report.mailboxes.saturating_add(1);
                    if decision.accrued {
                        report.accrued = report.accrued.saturating_add(1);
                    }
                }
                Err(error) => {
                    report.failed = report.failed.saturating_add(1);
                    tracing::warn!(
                        workspace = %workspace.id,
                        mailbox = %mailbox.id,
                        %error,
                        "a mailbox's daily allowance could not be recomputed; its ramp is \
                         unchanged until the next tick"
                    );
                }
            }
        }
        if partial.is_some() {
            report.more_to_come = true;
            break;
        }
        last_completed = Some(workspace.id);
    }

    // Where the next hour starts, by the same rule
    // `sweep::WorkspacePage::commit_through` applies to the other seven sweeps:
    // wrap only when the page was the last one *and* its final workspace was
    // finished. Anything else parks on the last workspace this pass completed.
    let finished_the_page = last_completed.is_some() && last_completed == last_of_page;
    let next = if !page_filled && finished_the_page {
        None
    } else {
        last_completed
    };
    let mut conn = scope.acquire(ctx.pool()).await?;
    if let Some(position) = partial {
        position.save(&mut conn, SWEEP, last_completed).await?;
    } else {
        tp_db::repo::sweep::advance(&mut conn, SWEEP, next).await?;
    }

    Ok(report)
}

/// The `mailbox_allowance` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowanceTick;

#[async_trait]
impl TickHandler for AllowanceTick {
    fn name(&self) -> &'static str {
        TICK_NAME
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = plan(ctx).await?;
        if report.more_to_come {
            // Not an error, and now literally true: the next tick continues
            // from `workspace_sweep_cursor`. Still worth reading — an instance
            // permanently at the ceiling has mailboxes whose ramp is updating
            // less often than hourly.
            tracing::info!(
                mailboxes = report.mailboxes,
                ceiling = MAILBOXES_PER_TICK,
                "the allowance sweep hit its per-tick ceiling; the remainder waits an interval"
            );
        }
        if report.failed > 0 {
            tracing::warn!(
                failed = report.failed,
                mailboxes = report.mailboxes,
                "some mailboxes' allowances could not be recomputed this pass"
            );
        }
        tracing::debug!(
            workspaces = report.workspaces,
            mailboxes = report.mailboxes,
            failed = report.failed,
            "allowance sweep finished"
        );
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The tick, ready to register.
#[must_use]
pub fn tick() -> Arc<dyn TickHandler> {
    Arc::new(AllowanceTick)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn the_tick_name_matches_the_seeded_row() {
        assert_eq!(AllowanceTick.name(), TICK_NAME);
        assert_eq!(TICK_NAME, "mailbox_allowance");
    }

    /// The day is the workspace's, not the instance's.
    ///
    /// 23:30 UTC is already tomorrow in Auckland and still today in New York.
    /// A sweep that used `now.date_naive()` for everyone would write one
    /// workspace's row against the wrong day, and `mailbox_daily`'s counters —
    /// which the send path keys by the *workspace's* local day — would then be
    /// read for a day the mailbox did not send on, silently refusing to accrue.
    #[test]
    fn the_local_day_follows_the_workspace_zone() {
        let now = Utc
            .with_ymd_and_hms(2026, 3, 10, 23, 30, 0)
            .single()
            .expect("a real instant");
        assert_eq!(
            local_today(now, "Pacific/Auckland").to_string(),
            "2026-03-11"
        );
        assert_eq!(
            local_today(now, "America/New_York").to_string(),
            "2026-03-10"
        );
        assert_eq!(local_today(now, "UTC").to_string(), "2026-03-10");
    }

    /// An unparseable zone must not take the sweep down with it.
    #[test]
    fn an_unknown_zone_falls_back_to_utc_rather_than_failing() {
        let now = Utc
            .with_ymd_and_hms(2026, 3, 10, 23, 30, 0)
            .single()
            .expect("a real instant");
        assert_eq!(
            local_today(now, "Mars/Olympus_Mons").to_string(),
            "2026-03-10"
        );
    }
}
