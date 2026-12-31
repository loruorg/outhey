//! Transmit one `scheduled_send`. The exactly-once path.
//!
//! # Module attachment
//!
//! `jobs/mod.rs` is WP-01's registration file and lists only the modules that
//! existed when it was written. The campaign tick and the pre-flight job are
//! attached here, from a file this package owns, exactly as `registry.rs` does
//! for the worker — two packages editing one registration file is the conflict
//! SPEC.md §5.0 rule 2 exists to prevent. `#[path]` on a module declared inside
//! `send_email.rs` resolves relative to `jobs/`, so these are the real
//! `jobs/campaign_tick.rs` and `jobs/preflight.rs`.
#[path = "campaign_tick.rs"]
pub mod campaign_tick;
#[path = "preflight.rs"]
pub mod preflight;

/// The transmission service, attached from the file that owns the only caller.
///
/// `services/mod.rs` is WP-01's registration file and its own comment warns
/// that a module attached with `#[path]` from elsewhere is a subsystem the
/// binary cannot see. That warning is about modules nothing declares — this one
/// is declared here, compiled, and re-exported below as
/// [`crate::jobs::send_email::send`], so the compiler and the binary both see
/// every line of it. Editing `services/mod.rs` from this package is the
/// two-packages-one-file conflict SPEC.md §5.0 rule 2 exists to prevent.
#[path = "../services/send.rs"]
pub mod send;

use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::Duration;
use tp_db::WorkspaceScope;
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::repo::workspace as workspace_repo;
use tp_domain::auth::Role;
use tp_domain::ids::{CampaignId, LeadId, MailboxId, ScheduledSendId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::jobs::send_email::send::{Disposition, ExecutionRequest, SendExecutor};
use crate::services::campaign::{CampaignService, build_schedule};
use crate::services::sending::{
    AdmissionPolicy, ClaimDecision, ClaimRequest, SendAdmission, SendAdmissionRequest,
    SendingService,
};
use crate::services::workspace::Tenant;

/// The registered kind.
pub const KIND: &str = "send.email";

/// The payload. **Identifiers only.**
///
/// A payload that carried the rendered body would be a snapshot, and a snapshot
/// goes stale between planning and running: the operator edits the step, the
/// lead unsubscribes, the mailbox is removed. Everything is re-read at claim
/// time, against the row the claim locks.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[allow(
    clippy::struct_field_names,
    reason = "every field is an identifier and the `_id` suffix is what says so; dropping it would make `campaign` read as a campaign"
)]
pub struct SendEmailPayload {
    /// The outbox row.
    pub scheduled_send_id: ScheduledSendId,
    /// The campaign, so the claim can read its policy without a join.
    pub campaign_id: CampaignId,
    /// The mailbox the rotation chose.
    pub mailbox_id: MailboxId,
}

/// Dispatch one send.
///
/// # What this handler owns, and what it does not
///
/// It owns **the limit stack and the claim**: re-reading the policy and the
/// schedule, evaluating every term, decrementing the mailbox's daily ceiling
/// inside the transaction that commits the compare-and-swap, and appending the
/// Message-ID before the first socket write.
///
/// It does not own the SMTP conversation. That is `tp-mail`'s, and the seam
/// between them is the fencing token this handler produces: the transport is
/// called between [`SendingService::begin_sending`] and
/// [`SendingService::mark_sent`], both of which refuse to write without the
/// token. A transport that could claim, or a claim that could open a socket,
/// would put "did it reach the database" and "did it reach the recipient" into
/// one function where neither can be reasoned about (design-backend.md §9.4).
#[derive(Debug, Clone)]
pub struct SendEmailHandler {
    /// This worker instance's id, written into `scheduled_send.claimed_by`.
    worker_id: uuid::Uuid,
}

impl SendEmailHandler {
    /// Build one for this process.
    #[must_use]
    pub fn new(worker_id: uuid::Uuid) -> Self {
        Self { worker_id }
    }

    /// The instance id this handler claims under.
    #[must_use]
    pub const fn worker_id(&self) -> uuid::Uuid {
        self.worker_id
    }

    /// Hand the claim to the executor and turn its report into a job outcome.
    ///
    /// # What the queue is told, and why
    ///
    /// The `scheduled_send` row is the record of what happened to the *message*.
    /// The job outcome is a statement about the *job*, and the two are not the
    /// same fact. In particular:
    ///
    /// * A message that went out is `Outcome::Done`, obviously.
    /// * A message that definitely did **not** go out is also `Outcome::Done`:
    ///   the row already carries `failed` or `deferred` with the server's own
    ///   words, and re-running this job would find the row gone and do nothing.
    ///   A dead-lettered job on top of a recorded failure is noise.
    /// * An **indeterminate** outcome is `Outcome::Done` as well, and this is
    ///   the one that matters: the queue must not retry it. A retry is a second
    ///   copy in a stranger's inbox. The row sits in `indeterminate` for the
    ///   Sent-folder probe or a human to resolve, which is what that status is
    ///   for.
    /// * Only a fault that left the row untouched is retryable.
    async fn transmit(
        &self,
        ctx: &AppCtx,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        payload: &SendEmailPayload,
        limit_reset_tz: &str,
    ) -> Result<Outcome, JobError> {
        let executor = SendExecutor::new(ctx.clone());
        let request = ExecutionRequest {
            campaign_id: payload.campaign_id,
            mailbox_id: payload.mailbox_id,
            limit_reset_tz: limit_reset_tz.to_owned(),
        };

        let report = executor
            .execute(tenant, claim, &request)
            .await
            .map_err(retryable("send_execute_failed"))?;

        for warning in &report.warnings {
            tracing::warn!(send_id = %claim.send_id, "{warning}");
        }

        match &report.disposition {
            Disposition::Sent { smtp_code, .. } => {
                tracing::info!(
                    send_id = %claim.send_id,
                    message_id = report.message_id.as_deref().unwrap_or("-"),
                    smtp_code = smtp_code.unwrap_or(0),
                    dkim_signed = report.dkim_signed,
                    "the server accepted the message after the terminating dot",
                );
                Ok(Outcome::Done)
            }
            Disposition::Failed { code, message, .. }
            | Disposition::NotAttempted { code, message } => {
                tracing::warn!(
                    send_id = %claim.send_id,
                    code = code.as_str(),
                    ceiling_released = report.ceiling_released,
                    "the send did not go out: {message}",
                );
                Ok(Outcome::Done)
            }
            Disposition::Indeterminate { code, message } => {
                // Never retried, never counted as a failure. The row is
                // `indeterminate` and the Message-ID is on it; the Sent-folder
                // probe or an operator resolves it from evidence.
                tracing::error!(
                    send_id = %claim.send_id,
                    message_id = report.message_id.as_deref().unwrap_or("-"),
                    code = code.as_str(),
                    "the outcome of this send is unknown and it will NOT be retried: {message}",
                );
                metrics::counter!("outhey_send_indeterminate_total").increment(1);
                Ok(Outcome::Done)
            }
        }
    }
}

impl Default for SendEmailHandler {
    fn default() -> Self {
        Self::new(uuid::Uuid::new_v4())
    }
}

#[async_trait]
impl JobHandler for SendEmailHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one send's journey from payload to socket is one ordered list of gates — payload, tenant, policy, admission, claim — and the order is the safety argument: admission before the claim is what keeps a refused lead from spending a ceiling. Splitting it would let a caller run the gates out of order"
    )]
    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent(
                "send_workspace_missing",
                "a send always belongs to a tenant",
            )
        })?;

        let tenant = system_tenant(ctx, workspace).await?;
        if let Some(id) = job.payload.get("scheduled_message_id") {
            let message = serde_json::from_value(id.clone()).map_err(|_| {
                JobError::permanent("send_payload_invalid", "Invalid outbox message id.")
            })?;
            return Box::pin(send::composed::dispatch(
                ctx,
                &tenant,
                self.worker_id,
                message,
            ))
            .await;
        }
        let payload: SendEmailPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("send_payload_invalid", error.to_string()))?;
        let sending = SendingService::new(ctx.clone());
        let campaigns = CampaignService::new(ctx.clone());

        // Everything the claim needs, read fresh. A stale limit does not limit.
        let policy = campaigns
            .policy(&tenant, payload.campaign_id)
            .await
            .map_err(permanent("send_policy_unreadable"))?;
        let schedule = campaigns
            .schedule(&tenant, payload.campaign_id)
            .await
            .map_err(permanent("send_schedule_unreadable"))?;
        let mailbox_limit = mailbox_daily_limit(ctx, &tenant, payload.mailbox_id)
            .await
            .unwrap_or(crate::services::campaign::tunables::FALLBACK_MAILBOX_DAILY_LIMIT);

        // ── admission, before anything is spent ─────────────────────────────
        //
        // `SendingService::claim` reserves the mailbox's daily slot and the
        // plan's period allowance inside its own transaction, so a refusal
        // decided after it has already consumed both on a message that will
        // never leave. This runs first, and a refused lead therefore costs
        // nothing: the row is `skipped` or `deferred` here, and
        // `lock_for_claim` matches neither `skipped` nor a `deferred` row
        // whose wait has not expired, so it cannot be marked sent afterwards.
        //
        // It runs on every attempt rather than once at plan time. A deferred
        // send comes back through this same method — that is what
        // `Outcome::Snooze` below does — and a gate the retry path skipped
        // would admit tomorrow's send against yesterday's facts.
        let lead_id = scheduled_lead(ctx, &tenant, payload.scheduled_send_id)
            .await
            .map_err(retryable("send_row_unreadable"))?;
        let admission = sending
            .admit_send(
                &tenant,
                &SendAdmissionRequest {
                    send_id: payload.scheduled_send_id,
                    campaign_id: payload.campaign_id,
                    lead_id,
                    policy: AdmissionPolicy::from(&policy),
                    limit_reset_tz: policy.fallback_tz.clone(),
                },
            )
            .await
            .map_err(retryable("send_admission_failed"))?;

        match &admission {
            SendAdmission::Refused { .. } => {
                metrics::counter!(
                    "outhey_send_admission_refused_total",
                    "reason" => admission.reason().to_owned(),
                )
                .increment(1);
                tracing::info!(
                    send_id = %payload.scheduled_send_id,
                    reason = admission.reason(),
                    "admission excluded this lead; the send was skipped and no ceiling was spent",
                );
                // Terminal for this row, and nothing is left to retry. The
                // reason is on the row and in `campaign_lead_admission`; a
                // dead-lettered job on top of a recorded decision is noise.
                return Ok(Outcome::Done);
            }
            SendAdmission::Held { retry_at, .. } => {
                metrics::counter!(
                    "outhey_send_admission_held_total",
                    "reason" => admission.reason().to_owned(),
                )
                .increment(1);
                let wait = retry_at
                    .signed_duration_since(ctx.now())
                    .to_std()
                    .unwrap_or(StdDuration::from_mins(15));
                tracing::info!(
                    send_id = %payload.scheduled_send_id,
                    reason = admission.reason(),
                    "admission held this lead; the send was deferred and no ceiling was spent",
                );
                // A hold is not a failure, for the same reason a limit is not:
                // `Snooze` reschedules without consuming an attempt, so a lead
                // whose company cap resets at midnight is not dead-lettered by
                // morning.
                return Ok(Outcome::Snooze {
                    after: wait.max(StdDuration::from_secs(30)),
                    reason: "admission_held",
                });
            }
            SendAdmission::Proceed => {}
        }

        let request = ClaimRequest {
            send_id: payload.scheduled_send_id,
            campaign_id: payload.campaign_id,
            mailbox_id: payload.mailbox_id,
            worker_id: self.worker_id,
            lease: Duration::minutes(5),
            mailbox_daily_limit: mailbox_limit,
            campaign_daily_limit: policy.daily_limit,
            mailbox_min_gap_seconds: policy.mailbox_min_gap_seconds,
            limit_reset_tz: policy.fallback_tz.clone(),
            schedule,
        };

        match sending
            .claim(&tenant, &request)
            .await
            .map_err(retryable("send_claim_failed"))?
        {
            ClaimDecision::Gone => Ok(Outcome::NoOp("another worker holds this send")),
            ClaimDecision::Deferred { verdict, retry_at } => {
                // A limit is not a failure. `Snooze` reschedules **without**
                // consuming an attempt, which is what keeps a campaign that is
                // merely outside its window overnight from dead-lettering every
                // one of its sends by morning.
                let wait = retry_at
                    .signed_duration_since(ctx.now())
                    .to_std()
                    .unwrap_or(StdDuration::from_mins(15));
                let term = verdict.binding().map_or("limit", |term| term.term);
                metrics::counter!("outhey_send_deferred_total", "term" => term.to_owned())
                    .increment(1);
                Ok(Outcome::Snooze {
                    after: wait.max(StdDuration::from_secs(30)),
                    reason: static_reason(term),
                })
            }
            ClaimDecision::Claimed { claim, verdict } => {
                metrics::counter!("outhey_send_claimed_total").increment(1);
                tracing::info!(
                    send_id = %claim.send_id,
                    attempt = claim.attempt_no,
                    epoch = claim.epoch,
                    mailbox_remaining = verdict
                        .terms
                        .iter()
                        .find(|term| term.term == "mailbox_daily")
                        .and_then(|term| term.remaining)
                        .unwrap_or(-1),
                    "claimed a send; the mailbox ceiling was spent in the same transaction",
                );
                self.transmit(ctx, &tenant, &claim, &payload, &request.limit_reset_tz)
                    .await
            }
        }
    }

    /// **Quarantine, not requeue.** A lease that expired on a send may have
    /// left a message on the wire, and running it again would put a second copy
    /// there. A human decides.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Quarantine
    }

    fn max_runtime(&self) -> Option<StdDuration> {
        Some(StdDuration::from_mins(2))
    }

    /// The per-kind ceiling only; the global worker concurrency is the real
    /// control.
    fn max_concurrency(&self) -> u32 {
        16
    }
}

/// The `scheduled_send.kind` the admission ladder is about.
///
/// Admission answers "should this **campaign** contact this person now". A
/// human's reply, a forward, an agent draft or a test send is not a campaign
/// step, and holding one because the recipient's company already had two
/// sequence emails today would be absurd. Today `campaign_tick::send_job` and
/// `SendExecutor::defer_soft_bounce` are the only producers of `send.email`
/// and both place `campaign_step` rows, so this predicate changes nothing —
/// which is exactly why it should be written down before a third producer
/// appears.
const ADMITTED_KIND: &str = "campaign_step";

/// Who this outbox row is addressed to, when admission has anything to say.
///
/// The payload carries identifiers only and the lead is not one of them, so it
/// is read from the row — which is the right place anyway: the row is what the
/// claim will lock, and a lead id copied into a queue payload could disagree
/// with it.
///
/// `Ok(None)` covers three things on purpose, and all three mean "no admission
/// decision to take": the row is not a campaign step; it has no lead, as a
/// `manual`, `test` or `warmup` send does not; or it has vanished, in which
/// case the claim that follows reports it `Gone`. None of those is an error.
/// A **failure to read** is, and is propagated rather than folded into `None`:
/// treating a database fault as "no lead" would fail open and send the message
/// the gate was meant to stop.
async fn scheduled_lead(
    ctx: &AppCtx,
    tenant: &Tenant,
    send: ScheduledSendId,
) -> Result<Option<LeadId>, tp_db::DbError> {
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    Ok(send_repo::find(&mut conn, tenant.workspace_id, send)
        .await?
        .filter(|row| row.kind == ADMITTED_KIND)
        .and_then(|row| row.lead_id))
}

/// Read a mailbox's daily campaign ceiling.
///
/// Queried here rather than through WP-06's repository, which is still a stub
/// at the time this package was written. One column, one predicate, and the
/// workspace leads it.
///
/// An unreadable or missing mailbox falls back to the conservative default
/// rather than to "unlimited": the failure mode of guessing high is a burnt
/// mailbox.
async fn mailbox_daily_limit(ctx: &AppCtx, tenant: &Tenant, mailbox: MailboxId) -> Option<i32> {
    let mut conn = tenant.scope.acquire(ctx.pool()).await.ok()?;
    sqlx::query_scalar::<_, i32>(
        "select daily_campaign_limit from mailbox where workspace_id = $1 and id = $2",
    )
    .bind(tenant.workspace_id.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .ok()
    .flatten()
}

/// A tenant for background work in one workspace.
///
/// The planner and the worker are not requests: there is no member to
/// authorise, and `WorkspaceScope::system_for` is the constructor that says so
/// out loud. The role is `Owner` because a background job acts for the
/// workspace itself and nothing narrower would let it read its own campaigns;
/// the isolation that matters is the scope, and that is still exactly one
/// workspace.
pub async fn system_tenant(ctx: &AppCtx, workspace: WorkspaceId) -> Result<Tenant, JobError> {
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("db_unavailable", error.to_string()))?;
    let preferences = workspace_repo::security_preferences(&mut conn, workspace)
        .await
        .unwrap_or_default();
    Ok(Tenant {
        workspace_id: workspace,
        role: Role::Owner,
        scope,
        preferences,
    })
}

/// Map a service error into a permanent job failure.
fn permanent<E: core::fmt::Display>(code: &'static str) -> impl Fn(E) -> JobError {
    move |error| JobError::permanent(code, error.to_string())
}

/// Map a service error into a retryable job failure.
fn retryable<E: core::fmt::Display>(code: &'static str) -> impl Fn(E) -> JobError {
    move |error| JobError::retryable(code, error.to_string())
}

/// `Outcome::Snooze` wants a `&'static str`. The limit terms are already
/// static, and this is the exhaustive map rather than a leak.
fn static_reason(term: &str) -> &'static str {
    match term {
        "send_window" => "send_window",
        "mailbox_daily" => "mailbox_daily_limit",
        "campaign_daily" => "campaign_daily_limit",
        "rate_gap" => "rate_gap",
        // The plan's period allowance, evaluated inside the claim transaction.
        // It only ever binds on a billing-enabled instance; a self-host cannot
        // reach it.
        "plan_quota" => "plan_quota",
        _ => "limit",
    }
}

/// Re-slot a send onto the next open minute.
///
/// Used when a campaign's schedule changed underneath its outbox: those rows
/// are planned for instants the campaign may no longer send at.
pub async fn reslot(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
    send: ScheduledSendId,
) -> Result<(), JobError> {
    let mut conn = tenant
        .scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("db_unavailable", error.to_string()))?;
    let windows = campaign_repo::list_schedules(&mut conn, tenant.workspace_id, campaign)
        .await
        .map_err(|error| JobError::retryable("schedule_unreadable", error.to_string()))?;
    let schedule = build_schedule(&windows, Vec::new())
        .map_err(|error| JobError::permanent("schedule_invalid", error.to_string()))?;
    let Some(next) = schedule.next_open(ctx.now()) else {
        return Ok(());
    };
    send_repo::defer(
        &mut conn,
        tenant.workspace_id,
        send,
        send_repo::DeferReason::SendWindow,
        next,
    )
    .await
    .map_err(|error| JobError::retryable("defer_failed", error.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kind_is_stable_and_matches_the_handler() {
        let handler = SendEmailHandler::default();
        assert_eq!(handler.kind(), KIND);
        assert_eq!(KIND, "send.email");
    }

    #[test]
    fn a_send_handler_quarantines_on_lease_expiry() {
        // The one setting on this handler that is not a preference. A lease
        // that expired mid-send may have left a message on the wire, so
        // requeuing it would put a second copy there.
        assert_eq!(
            SendEmailHandler::default().on_lease_expiry(),
            LeaseExpiry::Quarantine
        );
    }

    #[test]
    fn the_payload_carries_identifiers_and_never_a_rendered_message() {
        let payload = SendEmailPayload {
            scheduled_send_id: ScheduledSendId::new(),
            campaign_id: CampaignId::new(),
            mailbox_id: MailboxId::new(),
        };
        let json = serde_json::to_value(&payload).expect("serialises");
        let object = json.as_object().expect("an object");
        assert_eq!(object.len(), 3, "nothing but identifiers");
        for key in ["scheduled_send_id", "campaign_id", "mailbox_id"] {
            assert!(object.contains_key(key));
        }
        assert!(!object.contains_key("body_html"));
        assert!(!object.contains_key("subject"));
    }

    #[test]
    fn a_payload_round_trips() {
        let payload = SendEmailPayload {
            scheduled_send_id: ScheduledSendId::new(),
            campaign_id: CampaignId::new(),
            mailbox_id: MailboxId::new(),
        };
        let json = serde_json::to_value(&payload).expect("serialises");
        let back: SendEmailPayload = serde_json::from_value(json).expect("deserialises");
        assert_eq!(back.scheduled_send_id, payload.scheduled_send_id);
        assert_eq!(back.mailbox_id, payload.mailbox_id);
    }

    #[test]
    fn every_limit_term_maps_to_its_own_snooze_reason() {
        for term in [
            "send_window",
            "mailbox_daily",
            "campaign_daily",
            "rate_gap",
            "plan_quota",
        ] {
            assert_ne!(static_reason(term), "limit", "{term} needs its own reason");
        }
        assert_eq!(static_reason("something_new"), "limit");
    }

    #[test]
    fn a_deferred_send_snoozes_rather_than_failing() {
        // The distinction the queue turns on: a snooze does not consume an
        // attempt.
        let snooze = Outcome::Snooze {
            after: StdDuration::from_hours(1),
            reason: "send_window",
        };
        assert!(!snooze.is_terminal());
        assert_eq!(snooze.discriminator(), "snoozed");
    }

    #[test]
    fn two_handlers_in_one_process_hold_different_worker_ids() {
        // `claimed_by` is how an operator finds which instance is holding a
        // stuck send; two workers sharing an id would make that unanswerable.
        assert_ne!(
            SendEmailHandler::default().worker_id(),
            SendEmailHandler::default().worker_id()
        );
    }
}
