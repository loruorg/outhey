//! Reports cover a complete UTC period. After downtime we send one current
//! summary instead of a backlog of old notifications.

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Days, Duration, Months, Utc};
use tp_db::repo::report_schedule as repo;
use tp_db::{DbError, WorkspaceScope};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};

#[derive(Debug)]
pub struct ReportScheduleTick;

struct Window {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    next: DateTime<Utc>,
}

fn window(cadence: &str, now: DateTime<Utc>) -> Option<Window> {
    let offset = Duration::hours(9);
    let date = now.checked_sub_signed(offset)?.date_naive();
    let (start, end, next) = match cadence {
        "daily" => (date.pred_opt()?, date, date.succ_opt()?),
        "weekly" => {
            let end =
                date.checked_sub_days(Days::new(u64::from(date.weekday().num_days_from_monday())))?;
            (
                end.checked_sub_days(Days::new(7))?,
                end,
                end.checked_add_days(Days::new(7))?,
            )
        }
        "monthly" => {
            let end = date.with_day(1)?;
            (
                end.checked_sub_months(Months::new(1))?,
                end,
                end.checked_add_months(Months::new(1))?,
            )
        }
        _ => return None,
    };
    Some(Window {
        start: start.and_hms_opt(0, 0, 0)?.and_utc(),
        end: end.and_hms_opt(0, 0, 0)?.and_utc(),
        next: next.and_hms_opt(9, 0, 0)?.and_utc(),
    })
}

#[must_use]
pub fn next_run(cadence: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    window(cadence, now).map(|period| period.next)
}

#[async_trait]
impl TickHandler for ReportScheduleTick {
    fn name(&self) -> &'static str {
        "report_schedule"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let now = ctx.now();
        let pending = {
            let mut conn = WorkspaceScope::system().acquire(ctx.pool()).await?;
            repo::due(&mut conn, now).await?
        };
        let mut delivered = 0_u32;
        for (workspace, id) in pending {
            let mut tx = WorkspaceScope::system_for(workspace)
                .begin(ctx.pool())
                .await?;
            let Some(cadence) = repo::claim(&mut tx, workspace, id, now).await? else {
                continue;
            };
            let period = window(&cadence, now).ok_or_else(|| {
                TickError::new(
                    "invalid_report_period",
                    "Check the report cadence and worker clock.",
                )
            })?;
            let (sent, replies, bounced) =
                repo::totals(&mut tx, workspace, period.start, period.end).await?;
            let subject = format!(
                "Activity {} through {} UTC · {sent} sent · {replies} replies · {bounced} bounces",
                period.start.date_naive(),
                (period.end - Duration::days(1)).date_naive(),
            );
            let notified =
                repo::deliver(&mut tx, workspace, id, now, period.next, &subject).await?;
            tx.commit().await.map_err(DbError::from)?;
            delivered += u32::from(notified);
        }
        Ok(Some(serde_json::json!({"delivered": delivered})))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(stamp: &str) -> DateTime<Utc> {
        stamp.parse().expect("UTC timestamp")
    }

    #[test]
    fn scheduled_reports_use_complete_calendar_periods() {
        let now = at("2024-03-01T09:00:00Z");
        let monthly = window("monthly", now).expect("monthly");
        assert_eq!(monthly.start, at("2024-02-01T00:00:00Z"));
        assert_eq!(monthly.end, at("2024-03-01T00:00:00Z"));
        assert_eq!(monthly.next, at("2024-04-01T09:00:00Z"));
        assert_eq!(next_run("weekly", now), Some(at("2024-03-04T09:00:00Z")));
        assert_eq!(next_run("daily", now), Some(at("2024-03-02T09:00:00Z")));
        assert_eq!(next_run("daily", now - Duration::seconds(1)), Some(now));
        assert!(next_run("hourly", now).is_none());
    }
}
