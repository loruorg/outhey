//! Plan and send one mailbox's warmup day, and rescue what landed in spam.
//!
//! Two handlers live here because they are two halves of one loop:
//!
//! - [`WarmupPlanHandler`] (`warmup.plan`) chooses today's partners and writes
//!   the pairings. It is the half that must never fabricate traffic: a pool too
//!   small to fill the ramp yields fewer pairings and the day is recorded as
//!   `capped_by = pool_size`.
//! - [`WarmupRescueHandler`] (`warmup.rescue`) looks for a delivered message in
//!   the *receiving* mailbox and, when it is in spam, walks the rescue ladder —
//!   recording the server's own answer to every action.
//!
//! # The message header nobody else sees
//!
//! Warmup mail carries an `X-TP-Warm` HMAC so we recognise our own traffic
//! without matching on content. It is **never** signed into DKIM `h=` and
//! **never** present on campaign mail, so a recipient cannot use it to identify
//! a customer's cold email as machine-generated.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_db::repo::sweep::MailboxPosition;
use tp_db::repo::warmup as warmup_repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::MailboxId;

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::warmup::WarmupService;

/// The planning job's kind.
pub const PLAN_KIND: &str = "warmup.plan";

/// The rescue job's kind.
pub const RESCUE_KIND: &str = "warmup.rescue";

/// The header that marks our own warmup traffic.
///
/// Kept out of the DKIM `h=` list deliberately: signing it would publish, in a
/// verifiable form, that this message came from a warmup engine.
pub const WARM_HEADER: &str = "X-TP-Warm";

/// What the planning job carries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanPayload {
    /// The sending mailbox.
    pub mailbox_id: MailboxId,
}

/// What the rescue job carries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RescuePayload {
    /// The warmup message to look for.
    pub warmup_message_id: uuid::Uuid,
    /// Its partition key. Required: `warmup_message` is range-partitioned on
    /// `sent_at`, and a lookup without it scans every partition.
    pub sent_at: chrono::DateTime<chrono::Utc>,
    /// The mailbox that should have received it.
    pub recipient_mailbox_id: MailboxId,
}

/// Plan one mailbox's warmup day.
#[derive(Debug, Default, Clone, Copy)]
pub struct WarmupPlanHandler;

#[async_trait]
impl JobHandler for WarmupPlanHandler {
    fn kind(&self) -> &'static str {
        PLAN_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: PlanPayload =
            serde_json::from_value(job.payload.clone()).map_err(|error| {
                JobError::permanent("bad_payload", format!("warmup.plan payload: {error}"))
            })?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "warmup.plan acts for one workspace")
        })?;

        let today = ctx.now().date_naive();
        let scope = WorkspaceScope::system_for(workspace);
        let plan = WarmupService::new(ctx.clone())
            .plan_day(&scope, workspace, payload.mailbox_id, today)
            .await
            .map_err(|error| {
                if error.to_string().contains("no such mailbox") {
                    JobError::permanent("mailbox_gone", error.to_string())
                } else {
                    JobError::retryable("warmup_plan_failed", error.to_string())
                }
            })?;

        if plan.pairings.is_empty() {
            // Recorded distinctly rather than as a success: "the pool was too
            // small today" and "warmup ran" are different facts, and a queue
            // that reports both as `done` hides the first one.
            return Ok(Outcome::NoOp("no_eligible_partners"));
        }

        Ok(Outcome::Done)
    }

    /// Planning is a handful of queries; it should never take a minute.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(1))
    }

    /// Planning writes only pairing rows, and the unique index on
    /// `(pool, sender, recipient, day)` makes a second run a no-op — so a lost
    /// lease is safe to requeue.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }
}

/// Find a delivered warmup message and rescue it if it landed in spam.
#[derive(Debug, Default, Clone, Copy)]
pub struct WarmupRescueHandler;

#[async_trait]
impl JobHandler for WarmupRescueHandler {
    fn kind(&self) -> &'static str {
        RESCUE_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: RescuePayload =
            serde_json::from_value(job.payload.clone()).map_err(|error| {
                JobError::permanent("bad_payload", format!("warmup.rescue payload: {error}"))
            })?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "warmup.rescue acts for one workspace")
        })?;

        if ctx.config().egress.offline_mode {
            return Ok(Outcome::NoOp("offline_mode"));
        }

        crate::jobs::placement_test::observe(ctx, workspace, &payload).await
    }

    /// One IMAP session, a search and a handful of stores.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(2))
    }

    /// A rescue may send a reply, which puts a message on the wire. A lease
    /// that expired mid-flight must not be requeued blindly.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Quarantine
    }
}

/// Keep planning, delivery and observation in one registration group.
#[must_use]
pub fn handlers() -> Vec<Arc<dyn JobHandler>> {
    vec![
        Arc::new(WarmupPlanHandler),
        Arc::new(WarmupRescueHandler),
        Arc::new(crate::jobs::placement_test::Deliver),
    ]
}

// ── The pairing tick ────────────────────────────────────────────────────────

/// The `scheduler_tick.name` the pairing refresh serves (seeded in
/// `0061_queue_scheduler_tick.sql`, objid 14, hourly).
pub const PAIR_TICK: &str = "warmup_pair";

/// Mailboxes visited per tick.
///
/// The query is one indexed join and the enqueue is one statement, so this
/// bounds the batch rather than the work. A larger instance comes round on the
/// next hour, and [`PairReport::more_to_come`] is how that becomes visible instead
/// of a ramp that quietly stalls for the mailboxes at the end of the list.
pub const MAILBOXES_PER_TICK: i64 = 2_000;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep and separate from [`MAILBOXES_PER_TICK`] because the
/// workspace scan is one indexed query and the per-workspace read is not.
///
/// The ceiling this replaces was already derived from the shared one, so the
/// number does not change; the page now starts where the last tick stopped
/// instead of at the oldest workspace on the instance. Before that, a mailbox
/// enrolled in warmup in the five-thousand-and-first workspace was never paired,
/// so it sat on ramp day one for ever with a readiness gate that could not open
/// — the same symptom the missing producer used to cause, from a different
/// cause.
pub const SWEEP: tp_db::repo::sweep::SweepName = "warmup_pair";

/// What one pairing pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct PairReport {
    /// Mailboxes with warmup enabled and a pool.
    pub enabled: usize,
    /// Planning jobs that landed as new rows.
    pub enqueued: usize,
    /// Enqueues absorbed by a plan already queued for that mailbox and day.
    pub collapsed: usize,
    /// Whether this pass left work for the next tick — either the estate is
    /// larger than one page, or the mailbox budget cut the page short.
    ///
    /// Renamed from `truncated`: with the cursor in `workspace_sweep_cursor`
    /// nothing is dropped, so "truncated" was the wrong word for it.
    pub more_to_come: bool,
}

/// The `warmup.plan` job for one mailbox's day.
///
/// `dedupe_key` carries the **local date**, which is what makes an hourly tick
/// safe: within one day every enqueue after the first collapses onto the
/// queued job, and across days the key changes so a new plan is written. The
/// lock key is `warmup:<mailbox>` rather than `mailbox:<mailbox>` on purpose —
/// sharing the send path's key would make a mailbox's warmup planning wait
/// behind its campaign sends, which is a queue stall dressed up as a policy.
#[must_use]
pub fn plan_job(
    workspace: tp_domain::ids::WorkspaceId,
    mailbox: MailboxId,
    day: chrono::NaiveDate,
    now: chrono::DateTime<chrono::Utc>,
) -> Enqueue {
    Enqueue::new(PLAN_KIND, now)
        .for_workspace(workspace)
        .locked_on(format!("warmup:{mailbox}"))
        .deduped_on(format!("{PLAN_KIND}:{mailbox}:{day}"))
        .with_payload(serde_json::json!({ "mailbox_id": mailbox }))
}

/// Refresh every enrolled mailbox's warmup pairings.
///
/// # The gap this closes
///
/// `warmup.plan` is a complete, registered, tested handler that **nothing ever
/// enqueued**. Every mailbox an operator enrolled in warmup sat at ramp day one
/// forever: no pairings, no traffic, no placement data, and a readiness gate
/// that could never open. The scheduler row for `warmup_pair` existed the whole
/// time and was skipped-and-postponed because no handler answered to the name.
///
/// # Errors
///
/// Any database failure. A partial pass is not rolled back: a mailbox whose
/// plan is already queued does not need it un-queued, and the day-bucketed
/// dedupe key makes the next pass idempotent.
pub async fn pair(ctx: &AppCtx) -> Result<PairReport, TickError> {
    let now = ctx.now();
    // The pool's day, not each mailbox's. Warmup pairings are a property of the
    // pool, which spans time zones; `plan_day` takes the same date, so the key
    // here and the row it produces agree by construction.
    let day = now.date_naive();
    let billing = crate::services::billing::BillingService::new(ctx.clone()).enabled();

    // `workspace` is the one table a bare system scope can read;
    // `warmup_setting` and `mailbox` both carry the plain
    // `workspace_id = tp_current_workspace()` policy, so reading them
    // instance-wide finds nothing as `outhey_app`. Enumerate, then descend.
    let scope = WorkspaceScope::system();
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    let resume = MailboxPosition::load(&mut conn, SWEEP).await?;
    let page = tp_db::repo::sweep::next_page(&mut conn, SWEEP)
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    drop(conn);

    let mut report = PairReport {
        more_to_come: page.more_to_come(),
        ..PairReport::default()
    };

    let mut enrolled = Vec::new();
    // The cursor may only advance through the contiguous run of workspaces read
    // in full: once the mailbox budget cuts one short, the next tick has to
    // return to it.
    let mut last_completed = None;
    let mut partial = None;
    for &workspace in page.workspaces() {
        let budget =
            MAILBOXES_PER_TICK.saturating_sub(i64::try_from(enrolled.len()).unwrap_or(i64::MAX));
        if budget <= 0 {
            report.more_to_come = true;
            break;
        }
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope
            .acquire(ctx.pool())
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        // Warmup is email on the account of the customer, so it ends with the plan.
        let plan = crate::entitlement::enforce::resolve(&mut conn, billing, workspace, now)
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        if !plan.may_write() {
            last_completed = Some(workspace);
            continue;
        }
        let mut found = warmup_repo::enabled_mailboxes(
            &mut conn,
            workspace,
            resume.and_then(|position| position.after(workspace)),
            budget + 1,
        )
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
        drop(conn);
        partial = MailboxPosition::trim(
            workspace,
            &mut found,
            usize::try_from(budget).unwrap_or(0),
            |row| row.1,
        );
        enrolled.extend(found);
        if partial.is_some() {
            report.more_to_come = true;
            break;
        }
        last_completed = Some(workspace);
    }

    report.enabled = enrolled.len();
    if enrolled.is_empty() {
        // The cursor moves on an empty page too. Most workspaces on most
        // instances have nobody in warmup, and a cursor that only advanced when
        // it found somebody would never leave the first page.
        let mut conn = scope
            .acquire(ctx.pool())
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        page.commit_through(&mut conn, last_completed)
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        return Ok(report);
    }

    // One mailbox cannot be enrolled twice — `warmup_setting` is keyed on it —
    // but `enqueue_many` is a single statement and Postgres refuses to affect
    // one row twice, so the invariant is enforced here rather than assumed.
    let mut seen = std::collections::BTreeSet::new();
    let jobs: Vec<Enqueue> = enrolled
        .into_iter()
        .filter(|(_, mailbox, _)| seen.insert(*mailbox))
        .map(|(workspace, mailbox, _pool)| plan_job(workspace, mailbox, day, now))
        .collect();

    // Back to the bare system scope for the enqueue: `job` carries a
    // `tp_is_system()` arm, and one batch insert across every workspace is what
    // makes the dedupe key collapse correctly.
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    let queued = enqueue_many(&mut *conn, &jobs)
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    report.enqueued = queued.iter().filter(|row| row.inserted).count();
    report.collapsed = queued.len().saturating_sub(report.enqueued);
    if report.enqueued > 0 {
        let _ = tp_db::queue::notify::wake(&mut *conn, PLAN_KIND, true, now, now).await;
    }
    // After the enqueue: a failure to queue means nothing was planned for these
    // workspaces, and the next tick must come back to them.
    if let Some(position) = partial {
        position.save(&mut conn, SWEEP, last_completed).await?;
    } else {
        page.commit_through(&mut conn, last_completed).await?;
    }
    Ok(report)
}

/// The `warmup_pair` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct WarmupPairTick;

#[async_trait]
impl TickHandler for WarmupPairTick {
    fn name(&self) -> &'static str {
        PAIR_TICK
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = pair(ctx).await?;
        if report.more_to_come {
            tracing::info!(
                enabled = report.enabled,
                ceiling = MAILBOXES_PER_TICK,
                "the warmup pairing sweep left work for the next tick"
            );
        }
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The pairing tick, ready to register.
#[must_use]
pub fn pair_tick() -> Arc<dyn TickHandler> {
    Arc::new(WarmupPairTick)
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

    #[test]
    fn the_kinds_are_distinct_and_stable() {
        assert_eq!(WarmupPlanHandler.kind(), "warmup.plan");
        assert_eq!(WarmupRescueHandler.kind(), "warmup.rescue");
        assert_ne!(WarmupPlanHandler.kind(), WarmupRescueHandler.kind());
    }

    #[test]
    fn a_rescue_that_can_send_a_reply_quarantines_on_a_lost_lease() {
        // Every kind that can put a message on the wire must quarantine rather
        // than requeue, or a lost lease becomes a duplicate email.
        assert!(!WarmupRescueHandler.on_lease_expiry().is_automatic());
        assert!(
            WarmupPlanHandler.on_lease_expiry().is_automatic(),
            "planning writes idempotent rows and is safe to repeat"
        );
    }

    #[test]
    fn the_rescue_payload_carries_the_partition_key() {
        // `warmup_message` is range-partitioned on `sent_at`; a lookup without
        // it scans every partition.
        let payload = RescuePayload {
            warmup_message_id: uuid::Uuid::now_v7(),
            sent_at: chrono::Utc::now(),
            recipient_mailbox_id: MailboxId::new(),
        };
        let json = serde_json::to_value(&payload).unwrap();
        assert!(json.get("sent_at").is_some());
        assert_eq!(
            serde_json::from_value::<RescuePayload>(json).unwrap(),
            payload
        );
    }

    #[test]
    fn the_warm_header_is_named_once_so_it_cannot_drift_between_send_and_match() {
        assert_eq!(WARM_HEADER, "X-TP-Warm");
    }

    #[test]
    fn the_pairing_tick_name_matches_the_seeded_scheduler_row() {
        // `0061_queue_scheduler_tick.sql` seeds `warmup_pair` at objid 14,
        // hourly. A handler whose name does not match a seeded row is never
        // due, and every enrolled mailbox stays at ramp day one forever.
        assert_eq!(WarmupPairTick.name(), "warmup_pair");
        assert_eq!(PAIR_TICK, "warmup_pair");
    }

    #[test]
    fn the_pairing_tick_enqueues_the_kind_the_plan_handler_claims() {
        // The whole loop in one assertion: the tick's job kind must be the
        // string `WarmupPlanHandler` answers to, or the rows pile up unclaimed.
        let job = plan_job(
            tp_domain::ids::WorkspaceId::new(),
            MailboxId::new(),
            chrono::NaiveDate::from_ymd_opt(2026, 1, 5).expect("a real date"),
            chrono::Utc::now(),
        );
        assert_eq!(job.kind, PLAN_KIND);
        assert_eq!(job.kind, WarmupPlanHandler.kind());
        let parsed: PlanPayload =
            serde_json::from_value(job.payload).expect("the handler's payload type");
        assert!(
            job.workspace_id.is_some(),
            "warmup.plan refuses a job with no workspace"
        );
        assert_eq!(parsed.mailbox_id.to_string().len(), 36);
    }

    #[test]
    fn an_hourly_tick_plans_a_mailbox_once_a_day_and_again_the_next() {
        // `job_dedupe_idx` collapses queued jobs on the key. Without the date
        // in it, an hourly tick would either re-plan 24 times a day or — with a
        // date-free key — never plan again after the first job ran.
        let mailbox = MailboxId::new();
        let workspace = tp_domain::ids::WorkspaceId::new();
        let now = chrono::Utc::now();
        let monday = chrono::NaiveDate::from_ymd_opt(2026, 1, 5).expect("a real date");
        let tuesday = chrono::NaiveDate::from_ymd_opt(2026, 1, 6).expect("a real date");

        let nine = plan_job(workspace, mailbox, monday, now);
        let ten = plan_job(workspace, mailbox, monday, now);
        let next_day = plan_job(workspace, mailbox, tuesday, now);

        assert_eq!(nine.dedupe_key, ten.dedupe_key);
        assert_ne!(nine.dedupe_key, next_day.dedupe_key);
        assert_eq!(
            nine.dedupe_key,
            Some(format!("warmup.plan:{mailbox}:2026-01-05"))
        );
        assert!(
            nine.dedupe_key
                .as_deref()
                .is_some_and(|key| key.len() <= 200),
            "`job.dedupe_key` is CHECKed at 200 characters"
        );
    }

    #[test]
    fn warmup_planning_does_not_queue_behind_a_mailboxs_campaign_sends() {
        // Sharing `mailbox:<uuid>` with the send path would serialise planning
        // behind every send that mailbox owes, which is a stall, not a policy.
        let mailbox = MailboxId::new();
        let job = plan_job(
            tp_domain::ids::WorkspaceId::new(),
            mailbox,
            chrono::NaiveDate::from_ymd_opt(2026, 1, 5).expect("a real date"),
            chrono::Utc::now(),
        );
        assert_eq!(job.lock_key, Some(format!("warmup:{mailbox}")));
        assert_ne!(job.lock_key, Some(format!("mailbox:{mailbox}")));
    }

    #[test]
    fn a_pass_that_found_no_enrolled_mailbox_reports_zero_rather_than_silence() {
        let json = serde_json::to_value(PairReport::default()).expect("serialises");
        assert_eq!(json["enabled"], 0);
        assert_eq!(json["enqueued"], 0);
        assert_eq!(json["more_to_come"], false);
    }

    #[test]
    fn all_handlers_register_without_colliding() {
        let mut registry = crate::jobs::JobRegistry::new();
        for handler in handlers() {
            registry.register(handler).expect("distinct kinds");
        }
        assert_eq!(registry.len(), 3);
    }
}
