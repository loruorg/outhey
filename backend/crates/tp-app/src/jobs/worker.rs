//! The worker loop: claim, dispatch, heartbeat, finalise, drain.
//!
//! # Three properties worth naming
//!
//! - **`biased` in every `select!`.** Without it tokio picks a branch at random,
//!   and a busy queue can starve the shutdown branch indefinitely. With it,
//!   cancellation is always checked first.
//! - **Claim only what can start now.** A claimed job that sits waiting for a
//!   permit is a job holding a lease it is not using, which inflates lease
//!   pressure and makes a worker's death lose more work than it needs to.
//! - **The poll is the correctness path.** The `LISTEN`/`NOTIFY` wakeup only
//!   ever shortens a sleep. Delete every notification in the system and the only
//!   observable change is latency.
//!
//! # In-flight jobs are not cancelled by shutdown
//!
//! When the shutdown token fires the loop stops *claiming* and then waits for
//! what is already running. It does not cancel it. Interrupting a job mid-SMTP
//! manufactures exactly the indeterminate state design-backend.md §9.4 exists to
//! avoid: nobody can then say whether the message was delivered. The drain
//! deadline is the backstop, and a job still running at the deadline is left
//! alone for the reaper to classify by its own `on_lease_expiry`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::FutureExt as _;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tp_db::queue::{self, Finalize, JobFailure, JobRow, WorkerId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, Outcome};

/// The largest batch one claim will ask for, whatever the concurrency.
///
/// A big batch buffered in one worker is work that a second worker cannot take,
/// and it is work that is lost for a whole lease if this process dies.
const MAX_CLAIM_BATCH: i32 = 32;

/// How often the process writes its own heartbeat row, at most.
const WORKER_HEARTBEAT_PERIOD: Duration = Duration::from_secs(5);

/// A pool of job-executing tasks, driven by one claim loop.
#[derive(Debug)]
pub struct WorkerPool {
    ctx: AppCtx,
    instance: WorkerId,
    shutdown: CancellationToken,
    global: Arc<Semaphore>,
    per_kind: BTreeMap<&'static str, Arc<Semaphore>>,
    tracker: TaskTracker,
    claimed: Arc<AtomicU64>,
}

impl WorkerPool {
    /// Build a pool for this context.
    ///
    /// Mints the process's [`WorkerId`], which is the fencing identity every
    /// lease it takes is qualified with.
    #[must_use]
    pub fn new(ctx: AppCtx, shutdown: CancellationToken) -> Self {
        let concurrency = ctx.config().worker.concurrency.max(1) as usize;
        let per_kind = ctx
            .jobs()
            .kinds()
            .into_iter()
            .filter_map(|kind| {
                let limit = ctx.jobs().get(kind)?.max_concurrency();
                if limit == u32::MAX {
                    // No per-kind ceiling: the global semaphore is the only one
                    // in play, and an extra permit acquisition per job would be
                    // pure overhead.
                    return None;
                }
                let permits = usize::try_from(limit.max(1)).unwrap_or(concurrency);
                Some((kind, Arc::new(Semaphore::new(permits))))
            })
            .collect();

        Self {
            instance: WorkerId::new(),
            shutdown,
            global: Arc::new(Semaphore::new(concurrency)),
            per_kind,
            tracker: TaskTracker::new(),
            claimed: Arc::new(AtomicU64::new(0)),
            ctx,
        }
    }

    /// This process's worker identity.
    #[must_use]
    pub const fn instance(&self) -> WorkerId {
        self.instance
    }

    /// How many jobs this process has claimed since it started.
    #[must_use]
    pub fn claimed_total(&self) -> u64 {
        self.claimed.load(Ordering::Relaxed)
    }

    /// Run until the shutdown token fires, then drain.
    ///
    /// Self-contained: it registers the process in `worker_instance`, keeps
    /// `/readyz`'s worker heartbeat fresh, listens for wakeups, claims,
    /// dispatches, and on shutdown stops claiming, waits for in-flight work, and
    /// deregisters.
    ///
    /// A build with **no** registered handlers still runs the loop and still
    /// heartbeats — it just never claims. That is deliberate: a worker with
    /// nothing to do and a worker that is wedged must not look identical, and
    /// the boot log says which this is.
    #[expect(
        clippy::too_many_lines,
        reason = "the claim/dispatch/drain loop is one sequence; splitting it hides the order"
    )]
    pub async fn run(&self) {
        let registry = self.ctx.jobs();
        let kinds = registry.claimable_kinds();

        match &kinds {
            None => tracing::warn!(
                concurrency = self.ctx.config().worker.concurrency,
                "worker started with no job handlers registered — this build executes no jobs. \
                 It will heartbeat and claim nothing."
            ),
            Some(kinds) => tracing::info!(
                worker = %self.instance,
                concurrency = self.ctx.config().worker.concurrency,
                kinds = ?kinds,
                "worker started"
            ),
        }

        self.register().await;
        self.ctx.readiness().set_workers(true);

        // One listening connection for the whole process, fanned out in-process.
        // Its failure mode is latency and nothing else, so it is started without
        // being waited on.
        let listener = tp_db::listen::Listener::spawn(
            self.ctx.pool().clone(),
            vec![queue::JOB_CHANNEL.to_owned()],
        );
        let mut wakeups = listener.subscribe();

        let poll = self
            .ctx
            .config()
            .worker
            .poll_interval
            .max(Duration::from_millis(100));
        let mut idle = tp_db::queue::backoff::IdleBackoff::new(
            50,
            u64::try_from(poll.as_millis()).unwrap_or(2_000).max(50),
        );
        let mut last_worker_heartbeat = self.ctx.now();

        loop {
            if self.shutdown.is_cancelled() {
                break;
            }

            let now = self.ctx.now();
            self.ctx.readiness().heartbeat(now);
            metrics::gauge!("outhey_worker_heartbeat_age_seconds").set(0.0);
            if now - last_worker_heartbeat
                >= chrono::Duration::from_std(WORKER_HEARTBEAT_PERIOD)
                    .unwrap_or_else(|_| chrono::Duration::seconds(5))
            {
                last_worker_heartbeat = now;
                self.write_heartbeat(now).await;
            }

            let Some(kinds) = kinds.as_deref() else {
                // Nothing to claim. Still a live process: sleep and heartbeat.
                if self.sleep_or_wake(poll, &mut wakeups).await {
                    break;
                }
                continue;
            };

            // Never claim more than can start immediately.
            let permits = i32::try_from(self.global.available_permits())
                .unwrap_or(MAX_CLAIM_BATCH)
                .min(MAX_CLAIM_BATCH);
            if permits <= 0 {
                if self
                    .sleep_or_wake(Duration::from_millis(50), &mut wakeups)
                    .await
                {
                    break;
                }
                continue;
            }

            let claimed = queue::claim(self.ctx.pool(), self.instance, permits, kinds, now).await;
            let jobs = match claimed {
                Ok(jobs) => jobs,
                Err(error) => {
                    tracing::error!(%error, "claim failed");
                    if self
                        .sleep_or_wake(Duration::from_secs(2), &mut wakeups)
                        .await
                    {
                        break;
                    }
                    continue;
                }
            };

            if jobs.is_empty() {
                // The RNG is scoped so it is dropped before the await. `rand::rng()`
                // hands back a thread-local `ThreadRng`, which is `!Send`; holding it
                // across an await makes this whole future `!Send` and therefore
                // impossible to `tokio::spawn` — which is exactly why this loop was
                // never started.
                let wait = {
                    let mut rng = rand::rng();
                    idle.next(&mut rng)
                };
                if self.sleep_or_wake(wait, &mut wakeups).await {
                    break;
                }
                continue;
            }

            idle.reset();
            self.claimed.fetch_add(jobs.len() as u64, Ordering::Relaxed);

            for job in jobs {
                if !self.spawn_job(job).await {
                    break;
                }
            }
        }

        self.drain().await;
        listener.stop();
    }

    /// Sleep, or wake early on a notification. Returns `true` on shutdown.
    async fn sleep_or_wake(
        &self,
        wait: Duration,
        wakeups: &mut tokio::sync::broadcast::Receiver<tp_db::listen::Notification>,
    ) -> bool {
        tokio::select! {
            // Biased: cancellation is checked before a busy channel can starve it.
            biased;
            () = self.shutdown.cancelled() => true,
            received = wakeups.recv() => {
                // Both `Ok` and `Lagged` mean the same thing here: go and look.
                // A closed channel means the listener stopped, which is not a
                // reason to stop working — the poll still covers everything.
                if matches!(received, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                    tokio::time::sleep(wait).await;
                }
                false
            }
            () = tokio::time::sleep(wait) => false,
        }
    }

    /// Acquire the permits for one job and spawn it. `false` on shutdown.
    async fn spawn_job(&self, job: JobRow) -> bool {
        let Ok(permit) = Arc::clone(&self.global).acquire_owned().await else {
            // The semaphore is never closed; this branch exists so a closed one
            // cannot become a panic.
            return false;
        };
        let kind_permit = match self.per_kind.get(job.kind.as_str()) {
            Some(semaphore) => Arc::clone(semaphore).acquire_owned().await.ok(),
            None => None,
        };

        let ctx = self.ctx.clone();
        let instance = self.instance;
        self.tracker.spawn(async move {
            let _permits = (permit, kind_permit);
            execute(&ctx, instance, job).await;
        });
        true
    }

    /// Announce this process in `worker_instance`.
    async fn register(&self) {
        let registration = queue::WorkerRegistration {
            id: self.instance,
            hostname: hostname(),
            pid: i32::try_from(std::process::id()).unwrap_or(0),
            version: self.ctx.build_info().version.to_owned(),
            mode: self.ctx.config().mode.to_string(),
            kinds: self
                .ctx
                .jobs()
                .kinds()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            concurrency: i32::try_from(self.ctx.config().worker.concurrency).unwrap_or(1),
        };
        if let Err(error) =
            queue::lease::register_worker(self.ctx.pool(), &registration, self.ctx.now()).await
        {
            // Not fatal. The registry row is for the operator's worker list;
            // claiming does not depend on it, and refusing to start because a
            // cosmetic insert failed would be the wrong trade.
            tracing::warn!(%error, "could not register this worker instance");
        }
    }

    async fn write_heartbeat(&self, now: chrono::DateTime<chrono::Utc>) {
        let claimed = self.claimed.swap(0, Ordering::Relaxed);
        // Put it straight back into the running total so `claimed_total()` stays
        // meaningful in-process; the swap is only to compute the delta written.
        self.claimed.fetch_add(claimed, Ordering::Relaxed);
        if let Err(error) = queue::lease::worker_heartbeat(
            self.ctx.pool(),
            self.instance,
            now,
            i64::try_from(claimed).unwrap_or(0),
        )
        .await
        {
            tracing::debug!(%error, "worker heartbeat write failed");
        }
    }

    /// Stop claiming, wait for in-flight work, deregister.
    async fn drain(&self) {
        let deadline = self.ctx.config().shutdown_timeout;
        self.tracker.close();
        let in_flight = self.tracker.len();
        if in_flight > 0 {
            tracing::info!(
                in_flight,
                timeout_seconds = deadline.as_secs(),
                "worker stopped claiming; waiting for in-flight jobs to finish"
            );
        }
        if let Err(_elapsed) = tokio::time::timeout(deadline, self.tracker.wait()).await {
            // Left running on purpose. Killing a job mid-send is the one thing
            // worse than a slow shutdown; the reaper will classify whatever is
            // still holding a lease by that kind's own policy.
            tracing::warn!(
                still_running = self.tracker.len(),
                "the drain deadline passed with jobs still running. They are not being \
                 cancelled: an interrupted send cannot be classified. The reaper will \
                 requeue or quarantine them by their kind's on_lease_expiry."
            );
        }

        let now = self.ctx.now();
        if let Err(error) = queue::lease::mark_draining(self.ctx.pool(), self.instance, now).await {
            tracing::debug!(%error, "could not mark this worker as draining");
        }
        if let Err(error) = queue::lease::deregister_worker(self.ctx.pool(), self.instance).await {
            tracing::debug!(%error, "could not deregister this worker");
        }
        self.ctx.readiness().set_workers(false);
        tracing::info!(worker = %self.instance, "worker stopped");
    }
}

/// The process's hostname, or a stable placeholder.
fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Run one claimed job to a finalised state.
///
/// Every path through this function ends in exactly one [`Finalize`], or in a
/// deliberate write of nothing because the worker was fenced.
async fn execute(ctx: &AppCtx, instance: WorkerId, job: JobRow) {
    let span = tracing::info_span!(
        "job",
        kind = %job.kind,
        id = %job.id,
        attempt = job.attempts,
        workspace = ?job.workspace_id,
    );
    let _entered = span.enter();
    let started = std::time::Instant::now();

    // The fence. The heartbeat task cancels it the moment an update affects zero
    // rows, which means this worker's lease was stolen and it must not write.
    let fence = CancellationToken::new();
    let heartbeat = spawn_heartbeat(ctx.clone(), instance, &job, fence.clone());

    let handler = ctx.jobs().get(job.kind.as_str()).cloned();
    let task = handler
        .as_ref()
        .map_or("unknown_job", |handler| handler.kind());
    let outcome = ctx
        .traces()
        .step(task, job.attempts, async {
            match handler {
                None => {
                    // An older binary meeting a newer queue. Dead-letter it by name
                    // rather than crash-looping or, worse, marking it done.
                    Err(JobError::permanent(
                        "unknown_kind",
                        format!(
                            "this build has no handler for `{}`. The job is dead-lettered rather \
                         than dropped; it is replayable once a build that knows the kind is \
                         deployed.",
                            job.kind
                        ),
                    ))
                }
                Some(handler) => {
                    let envelope = JobEnvelope {
                        id: job.id,
                        kind: job.kind.clone(),
                        workspace_id: job.workspace_id,
                        payload: job.payload.clone(),
                        attempt: u32::try_from(job.attempts).unwrap_or(1),
                    };
                    tokio::select! {
                        biased;
                        () = fence.cancelled() => Err(JobError::permanent(
                            "fenced",
                            "this worker's lease was stolen while the job ran",
                        )),
                        result = run_caught(&handler, ctx, &envelope) => result,
                    }
                }
            }
        })
        .await;

    heartbeat.abort();

    let fenced = fence.is_cancelled();
    let elapsed = started.elapsed();
    metrics::histogram!("outhey_job_duration_seconds", "kind" => job.kind.clone())
        .record(elapsed.as_secs_f64());

    if fenced {
        // Write nothing. The new holder owns this row, and a second writer would
        // clobber whatever it records. For a send, the compare-and-swap of §9.2
        // has already prevented the duplicate regardless.
        metrics::counter!("outhey_job_fenced_total", "kind" => job.kind.clone()).increment(1);
        tracing::warn!("fenced mid-job; nothing was written");
        return;
    }

    let now = ctx.now();
    let action = decide(&job, outcome, now);
    match queue::finalize(ctx.pool(), &job, instance, &action, now).await {
        Ok(true) => tracing::debug!(
            outcome = action.outcome(),
            duration_ms = elapsed.as_millis(),
            "job finished"
        ),
        Ok(false) => tracing::warn!("the lease was gone by the time the result was written"),
        Err(error) => {
            // The job ran. The result could not be recorded. The lease will
            // expire and the reaper will apply this kind's policy — which for a
            // send is quarantine, exactly because this case exists.
            tracing::error!(%error, "could not record the job's result");
        }
    }
}

/// Run the handler with panics contained.
///
/// A panicking handler must not take the worker down with it, and it must not be
/// retried: a panic is a bug, and retrying a bug produces the same panic while
/// consuming attempts (design-backend.md §13.5).
async fn run_caught(
    handler: &Arc<dyn JobHandler>,
    ctx: &AppCtx,
    envelope: &JobEnvelope,
) -> Result<Outcome, JobError> {
    let future = std::panic::AssertUnwindSafe(handler.execute(ctx, envelope));
    match future.catch_unwind().await {
        Ok(result) => result,
        Err(payload) => {
            let detail = panic_message(&payload);
            metrics::counter!("outhey_job_panic_total", "kind" => envelope.kind.clone())
                .increment(1);
            tracing::error!(
                kind = %envelope.kind,
                job = %envelope.id,
                detail = %detail,
                "a job handler panicked; the worker survived and the job is dead-lettered"
            );
            Err(JobError::permanent("panic", detail))
        }
    }
}

/// Best-effort text from a panic payload.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    payload.downcast_ref::<&'static str>().map_or_else(
        || {
            payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_else(|| "a job handler panicked".to_owned())
        },
        |message| (*message).to_owned(),
    )
}

/// Turn a handler's result into the row write it implies.
///
/// Split out and pure so that every branch — including "attempts exhausted" and
/// "snooze does not consume an attempt" — is unit-testable without a database.
fn decide(
    job: &JobRow,
    outcome: Result<Outcome, JobError>,
    now: chrono::DateTime<chrono::Utc>,
) -> Finalize {
    match outcome {
        Ok(Outcome::Done) => Finalize::Success {
            outcome: "done",
            result: None,
        },
        Ok(Outcome::NoOp(reason)) => Finalize::Success {
            outcome: "no_op",
            result: Some(serde_json::json!({ "no_op": reason })),
        },
        Ok(Outcome::Snooze { after, reason }) => Finalize::Snooze {
            run_at: now
                + chrono::Duration::from_std(after)
                    .unwrap_or_else(|_| chrono::Duration::minutes(15)),
            reason: JobFailure::retryable(reason, "the handler asked to be rescheduled")
                .stamp(job.attempts, now),
        },
        Ok(Outcome::Abandon { reason }) => Finalize::Dead {
            exhausted: false,
            error: JobFailure::permanent("abandoned", reason).stamp(job.attempts, now),
        },
        Err(JobError::Permanent { code, message }) => Finalize::Dead {
            exhausted: false,
            error: JobFailure::permanent(code, message).stamp(job.attempts, now),
        },
        Err(JobError::Retryable { code, message }) => {
            let failure = JobFailure::retryable(code, message).stamp(job.attempts, now);
            if job.is_final_attempt() {
                Finalize::Dead {
                    exhausted: true,
                    error: failure,
                }
            } else {
                let policy = queue::RetryPolicy::for_kind(&job.kind);
                let attempt = u32::try_from(job.attempts).unwrap_or(1);
                Finalize::Retry {
                    run_at: queue::next_run_at(now, attempt, policy, &mut rand::rng()),
                    error: failure,
                }
            }
        }
    }
}

/// Keep the lease alive, and cancel `fence` the instant it is lost.
fn spawn_heartbeat(
    ctx: AppCtx,
    instance: WorkerId,
    job: &JobRow,
    fence: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let pool = ctx.pool().clone();
    let id = job.id;
    let lock_key = job.lock_key.clone();
    let lease_seconds = job.lease_seconds;
    // A third of the lease, floored at five seconds: three chances to renew
    // before anything can steal it.
    let period = Duration::from_secs(
        u64::try_from(lease_seconds)
            .unwrap_or(120)
            .checked_div(3)
            .unwrap_or(40)
            .max(5),
    );

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(period).await;
            let now = ctx.now();
            match queue::heartbeat(&pool, id, instance, lock_key.as_deref(), now, lease_seconds)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    fence.cancel();
                    break;
                }
                // A failed heartbeat is *not* a fence. A transient network error
                // must not abort a send that is halfway through its SMTP
                // conversation; keep trying until the lease genuinely goes.
                Err(error) => tracing::warn!(%error, "heartbeat failed; still holding the job"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, TimeZone as _, Utc};
    use tp_db::queue::JobStatus;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 8, 5, 12, 0, 0)
            .single()
            .expect("a real instant")
    }

    fn job(attempts: i32, max_attempts: i32) -> JobRow {
        JobRow {
            id: tp_domain::ids::JobId::new(),
            kind: "dns.check".to_owned(),
            workspace_id: None,
            lock_key: Some("domain:example.com".to_owned()),
            dedupe_key: None,
            priority: 100,
            run_at: now(),
            status: JobStatus::Running,
            attempts,
            max_attempts,
            snoozes: 0,
            lease_seconds: 120,
            lease_expires_at: Some(now()),
            locked_by: None,
            cancel_requested: false,
            outcome: None,
            payload: serde_json::json!({}),
            result: None,
            last_error: None,
            trace_id: None,
            enqueued_by: None,
            created_at: now(),
            started_at: Some(now()),
            finished_at: None,
        }
    }

    #[test]
    fn a_retryable_failure_before_the_last_attempt_is_rescheduled() {
        let action = decide(
            &job(1, 5),
            Err(JobError::retryable("dns_timeout", "no answer")),
            now(),
        );
        match action {
            Finalize::Retry { run_at, error } => {
                assert!(
                    run_at >= now(),
                    "the retry must not be scheduled in the past"
                );
                assert_eq!(error.code, "dns_timeout");
                assert_eq!(error.attempt, Some(1));
                assert!(error.retryable);
            }
            other => panic!("expected a retry, got {other:?}"),
        }
    }

    #[test]
    fn the_last_attempt_of_a_retryable_failure_dead_letters_as_exhausted() {
        let action = decide(
            &job(5, 5),
            Err(JobError::retryable("dns_timeout", "no answer")),
            now(),
        );
        match action {
            Finalize::Dead { exhausted, error } => {
                assert!(
                    exhausted,
                    "attempts ran out on something that could have worked"
                );
                assert_eq!(error.code, "dns_timeout");
            }
            other => panic!("expected a dead letter, got {other:?}"),
        }
        assert_eq!(
            decide(&job(5, 5), Err(JobError::retryable("x", "y")), now()).status(),
            JobStatus::Failed
        );
    }

    #[test]
    fn a_permanent_failure_never_gets_a_second_attempt() {
        let action = decide(
            &job(1, 5),
            Err(JobError::permanent("smtp_rejected", "550 5.1.1")),
            now(),
        );
        assert!(
            matches!(
                action,
                Finalize::Dead {
                    exhausted: false,
                    ..
                }
            ),
            "a permanent failure must not consume the remaining attempts one by one"
        );
        assert_eq!(action.status(), JobStatus::DeadLettered);
    }

    #[test]
    fn a_panic_is_permanent_and_never_retried() {
        // §13.5: a panic is a bug, and retrying a bug produces the same panic
        // while consuming attempts.
        let action = decide(
            &job(1, 5),
            Err(JobError::permanent("panic", "index out of bounds")),
            now(),
        );
        match action {
            Finalize::Dead { exhausted, error } => {
                assert!(!exhausted);
                assert_eq!(error.code, "panic");
                assert!(!error.retryable);
            }
            other => panic!("expected a dead letter, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_kind_is_dead_lettered_by_name_rather_than_dropped() {
        let action = decide(
            &job(1, 5),
            Err(JobError::permanent(
                "unknown_kind",
                "this build has no handler for `future.kind`",
            )),
            now(),
        );
        match action {
            Finalize::Dead { error, .. } => {
                assert_eq!(error.code, "unknown_kind");
                assert!(
                    error.message.contains("future.kind"),
                    "the operator has to be able to tell which kind is orphaned"
                );
            }
            other => panic!("expected a dead letter, got {other:?}"),
        }
    }

    #[test]
    fn a_snooze_honours_the_handlers_own_interval() {
        let action = decide(
            &job(1, 5),
            Ok(Outcome::Snooze {
                after: Duration::from_hours(1),
                reason: "gmail_rate_4728",
            }),
            now(),
        );
        match action {
            Finalize::Snooze { run_at, reason } => {
                assert_eq!(
                    run_at,
                    now() + chrono::Duration::hours(1),
                    "Snooze is authoritative and overrides the backoff curve"
                );
                assert_eq!(reason.code, "gmail_rate_4728");
            }
            other => panic!("expected a snooze, got {other:?}"),
        }
    }

    #[test]
    fn a_no_op_is_a_success_that_still_says_nothing_happened() {
        let action = decide(&job(1, 5), Ok(Outcome::NoOp("already sent")), now());
        match action {
            Finalize::Success { outcome, result } => {
                assert_eq!(outcome, "no_op");
                assert_eq!(
                    result.as_ref().and_then(|value| value["no_op"].as_str()),
                    Some("already sent")
                );
            }
            other => panic!("expected a success, got {other:?}"),
        }
    }

    #[test]
    fn an_abandon_carries_the_handlers_reason_to_the_operator() {
        let action = decide(
            &job(1, 5),
            Ok(Outcome::Abandon {
                reason: "the mailbox was disconnected".to_owned(),
            }),
            now(),
        );
        match action {
            Finalize::Dead { exhausted, error } => {
                assert!(!exhausted);
                assert_eq!(error.message, "the mailbox was disconnected");
            }
            other => panic!("expected a dead letter, got {other:?}"),
        }
    }

    #[test]
    fn a_retry_delay_stays_inside_the_kinds_curve() {
        // dns.check: base 60 s, cap 6 h. Attempt 2 must land within 4 minutes.
        for _ in 0..100 {
            let action = decide(&job(2, 4), Err(JobError::retryable("x", "y")), now());
            if let Finalize::Retry { run_at, .. } = action {
                assert!(run_at >= now());
                assert!(run_at <= now() + chrono::Duration::minutes(4));
            } else {
                panic!("expected a retry");
            }
        }
    }

    #[test]
    fn a_panic_payload_is_readable_however_it_was_raised() {
        let from_str: Box<dyn std::any::Any + Send> = Box::new("index out of bounds");
        assert_eq!(panic_message(&from_str), "index out of bounds");

        let from_string: Box<dyn std::any::Any + Send> =
            Box::new("assertion failed: x > 0".to_owned());
        assert_eq!(panic_message(&from_string), "assertion failed: x > 0");

        let from_nothing: Box<dyn std::any::Any + Send> = Box::new(42_u8);
        assert_eq!(panic_message(&from_nothing), "a job handler panicked");
    }
}
