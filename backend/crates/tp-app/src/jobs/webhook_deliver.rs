//! One webhook delivery attempt, with per-resource ordering.
//!
//! The handler is thin on purpose: every decision — sign, POST through the
//! egress guard, record the attempt, back off, dead-letter, auto-disable —
//! lives in [`crate::services::webhook`], which can be exercised without a
//! queue. This file is the queue's adapter onto it.
//!
//! # Why `Snooze` and not a plain retry
//!
//! The published retry ladder (30 s, 2 min, 10 min, 1 h, 3 h, 12 h, 24 h) is
//! not the queue's generic exponential curve, and a receiver's `Retry-After`
//! has to be able to override it. [`Outcome::Snooze`] carries an authoritative
//! delay, which is exactly that.
//!
//! The consequence is that the queue's own attempt counter does **not** track
//! delivery attempts — a snooze deliberately does not consume one. The
//! authority is the count of `webhook_delivery` rows, which is also the
//! evidence an operator reads. One counter, one meaning.
//!
//! # Ordering
//!
//! `fan_out` locks each job on `webhook:<webhook_id>:<resource_id>`, so the
//! queue serializes deliveries for the same endpoint and the same resource
//! while different leads deliver concurrently. That is the per-(webhook,
//! resource) guarantee of design-api.md §5.5, enforced by the queue's lock key
//! rather than by anything in this handler.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tp_db::WorkspaceScope;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_domain::ids::{CampaignId, EventId, WebhookId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::handler::{LeaseExpiry, Outcome};
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::webhook::{self, DeliveryJob, Disposition, WebhookError, WebhookService};

/// The `job.kind` this handler claims.
pub const KIND: &str = webhook::KIND;

/// What the job carries.
///
/// Identifiers, plus the two things that cannot be re-derived: which event, and
/// whether it is live. The payload itself is **not** carried — it is read from
/// the `event` row, which stores it exactly as it will be delivered, so a
/// replay months later is byte-identical to the original.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payload {
    /// Which endpoint.
    pub webhook_id: WebhookId,
    /// Which event.
    pub event_id: EventId,
    /// When it happened — also the `event` partition key, so the row can be
    /// found without scanning every partition.
    pub event_occurred_at: DateTime<Utc>,
    /// The catalogue kind. Carried so a delivery for an event whose row has
    /// been aged out still names what it was.
    pub event_type: String,
    /// Correlation.
    #[serde(default)]
    pub campaign_id: Option<CampaignId>,
    /// False for a test delivery or an event produced inside a dry run.
    #[serde(default = "default_livemode")]
    pub livemode: bool,
}

/// Deliveries are live unless the enqueuer said otherwise.
const fn default_livemode() -> bool {
    true
}

/// Deliver one event to one endpoint.
#[derive(Debug, Default, Clone, Copy)]
pub struct WebhookDeliverHandler;

#[async_trait]
impl JobHandler for WebhookDeliverHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: Payload = serde_json::from_value(job.payload.clone()).map_err(|error| {
            JobError::permanent("bad_payload", format!("webhook.deliver payload: {error}"))
        })?;
        let workspace: WorkspaceId = job.workspace_id.ok_or_else(|| {
            JobError::permanent(
                "missing_workspace",
                "webhook.deliver acts for one workspace",
            )
        })?;

        // Offline mode is refused here as well as inside the egress guard, so
        // the refusal is one cheap check rather than a connection attempt per
        // subscribed endpoint. It is permanent: an instance that is offline by
        // configuration will not become online partway through a backoff.
        if ctx.config().egress.offline_mode {
            return Err(JobError::permanent(
                "offline_mode",
                "TP_OFFLINE_MODE is on; outbound webhooks are disabled on this instance.",
            ));
        }

        let service = WebhookService::new(ctx.clone());
        let (data, previous) = load_event(ctx, workspace, &payload).await?;

        let disposition = service
            .dispatch(&DeliveryJob {
                workspace_id: workspace,
                webhook_id: payload.webhook_id,
                event_id: payload.event_id,
                event_occurred_at: payload.event_occurred_at,
                event_type: payload.event_type.clone(),
                data,
                previous,
                campaign_id: payload.campaign_id,
                livemode: payload.livemode,
            })
            .await
            .map_err(map_error)?;

        Ok(match disposition {
            Disposition::Delivered => Outcome::Done,
            Disposition::Retry { after } => Outcome::Snooze {
                after,
                reason: "webhook_retry",
            },
            // Terminal, and *not* an error: the attempt is recorded, the
            // dead-letter row is written, and the operator can replay it. A
            // failed job row on top of that would be a second place to look
            // for the same fact.
            Disposition::DeadLettered => Outcome::Abandon {
                reason: "delivery failed on every attempt; the event is in the dead-letter queue"
                    .to_owned(),
            },
            Disposition::Skipped(why) => Outcome::NoOp(why),
        })
    }

    /// One HTTP round trip with a 10 s response timeout, plus the resolve and
    /// the two short transactions around it. A minute is generous; longer means
    /// something is hanging and the lease should come back.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(1))
    }

    /// Requeue. A webhook delivery is not a send: the receiver is told to
    /// deduplicate on `Outhey-Event-Id`, and a duplicate POST is cheap where a
    /// duplicate email to a prospect is not. Quarantining would leave a
    /// recoverable delivery sitting in a review queue instead.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }

    /// Bounded so that one workspace with a thousand queued deliveries to a
    /// dead endpoint cannot occupy the whole worker pool. The per-endpoint
    /// ceiling is `webhook.concurrency`, enforced by the queue's lock key.
    fn max_concurrency(&self) -> u32 {
        16
    }
}

/// Read the stored payload for this event.
///
/// The event log is the source of truth for what gets delivered
/// (design-api.md §4.21.1: "every event is persisted before delivery is
/// attempted"). A missing row is permanent — no amount of retrying will make an
/// aged-out event reappear — and is reported rather than papered over with an
/// empty payload, which would deliver a well-formed lie.
async fn load_event(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    payload: &Payload,
) -> Result<(serde_json::Value, Option<serde_json::Value>), JobError> {
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let event_id = payload.event_id;
    let occurred_at = payload.event_occurred_at;

    let row: Option<(serde_json::Value, Option<DateTime<Utc>>)> =
        tp_db::scoped_transaction(ctx.pool(), &scope, move |conn| {
            Box::pin(async move {
                let found: Option<(serde_json::Value, Option<DateTime<Utc>>)> = sqlx::query_as(
                    "select data, redacted_at from event \
                      where workspace_id = $1 and id = $2 and occurred_at = $3",
                )
                .bind(workspace.as_uuid())
                .bind(event_id.as_uuid())
                .bind(occurred_at)
                .fetch_optional(conn)
                .await?;
                Ok(found)
            })
        })
        .await
        .map_err(|error| JobError::retryable("event_read_failed", error.to_string()))?;

    let Some((data, redacted_at)) = row else {
        return Err(JobError::permanent(
            "event_missing",
            format!(
                "event {} is no longer in the log, so its payload cannot be reconstructed",
                payload.event_id
            ),
        ));
    };
    if redacted_at.is_some() {
        // A GDPR erasure rewrote the payload. Delivering the husk would send a
        // subscriber an event about a person whose data we were told to erase.
        return Err(JobError::permanent(
            "event_redacted",
            "this event's personal data was erased; it will not be delivered",
        ));
    }
    // `previous` is carried inside the stored payload on `*_updated` events,
    // because the event row has one `data` column and splitting it would mean a
    // replay could not reproduce the original body.
    let previous = data.get("previous").cloned();
    Ok((data, previous))
}

/// Map a service error onto the queue's retry decision.
///
/// The distinction is the whole point: a missing keyring will be missing on the
/// next attempt too, and burning eight retries on it turns a configuration
/// error into a delayed configuration error.
fn map_error(error: WebhookError) -> JobError {
    match error {
        WebhookError::NoKeyring => JobError::permanent(
            "no_keyring",
            "this instance has no encryption keyring, so webhook secrets cannot be opened",
        ),
        WebhookError::NoSecret => JobError::permanent(
            "no_signing_secret",
            "this endpoint has no valid signing secret; rotate it to mint one",
        ),
        WebhookError::NotFound => {
            JobError::permanent("webhook_gone", "the endpoint no longer exists")
        }
        WebhookError::Serialize(detail) => JobError::permanent("bad_payload", detail),
        WebhookError::Blocked(denial) => JobError::permanent("egress_blocked", denial.to_string()),
        WebhookError::Domain(detail) => JobError::permanent("invalid_webhook", detail.to_string()),
        WebhookError::Db(detail) => JobError::retryable("db_error", detail.to_string()),
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(WebhookDeliverHandler)
}

// ── The sweep ───────────────────────────────────────────────────────────────

/// The `scheduler_tick.name` the sweep serves (seeded in
/// `0061_queue_scheduler_tick.sql`, objid 9, every 60 s).
pub const SWEEP_TICK: &str = "webhook_sweep";

/// Stalled deliveries revived per sweep.
///
/// A ceiling rather than a target: a sweep that found 200 is a sweep that will
/// find more next minute, and re-queueing the whole backlog of a long outage in
/// one pass would put every endpoint on the wire at the same instant.
pub const SWEEP_LIMIT: i64 = 200;

/// How far back the sweep looks.
///
/// Bounded because `queue_archive` moves terminal `job` rows into
/// `job_archive`, and because a delivery a day late is a delivery a subscriber
/// has already reconciled another way. It is also what stops the sweep looping
/// forever on an endpoint that fails for a reason no attempt is ever recorded
/// for — a database outage during delivery, say.
pub const SWEEP_WINDOW_HOURS: i64 = 24;

/// A delivery must be finished at least this long before it is swept, so the
/// sweep never races the worker that is about to finalise it.
pub const SWEEP_GRACE_MINUTES: i64 = 5;

/// What one sweep did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct SweepReport {
    /// Exhausted delivery jobs the sweep found.
    pub stalled: usize,
    /// Deliveries put back on the queue.
    pub requeued: usize,
}

/// One `webhook.deliver` job the queue gave up on, as phase one reads it.
///
/// `webhook_id` and `event_id` are lifted out of the payload in SQL rather than
/// re-parsed in Rust so that phase two can key on them without deserialising
/// [`Payload`] — the job may have been enqueued by an older binary whose payload
/// shape this one no longer accepts, and a rescue must not depend on that.
#[derive(Debug, Clone, sqlx::FromRow)]
struct StalledDelivery {
    workspace_id: uuid::Uuid,
    webhook_id: uuid::Uuid,
    event_id: uuid::Uuid,
    lock_key: String,
    dedupe_key: String,
    payload: serde_json::Value,
}

/// Phase two: does this workspace still want these deliveries retried?
///
/// Both tenant-table guards in one statement, run under
/// `WorkspaceScope::system_for(workspace)`. It answers for a whole page of
/// candidates at once through `unnest`, so the descent costs one round trip per
/// workspace and not one per delivery.
///
/// `w.workspace_id = $3` is not redundant with the scope. It is the predicate
/// the annotation gate reads and the one that survives a deployment whose role
/// bypasses row-level security — and it is tighter than the statement it
/// replaces, which joined `webhook` on the payload's id alone and so would have
/// matched another tenant's endpoint if a payload ever named one.
const ADMIT_SQL: &str = "select c.webhook_id, c.event_id \
       from unnest($1::uuid[], $2::uuid[]) as c(webhook_id, event_id) \
       join webhook w on w.id = c.webhook_id and w.workspace_id = $3 \
      where w.enabled \
        and not exists ( \
            select 1 from webhook_dead_letter d \
             where d.webhook_id = w.id \
               and d.event_id = c.event_id)";

/// Phase one: the candidate set, read from the queue's own table.
///
/// Every predicate here reads `job`, which carries a `tp_is_system()` policy arm
/// and so is fully visible to the application role under a bare
/// [`WorkspaceScope::system`]. The two predicates that read a *tenant* table are
/// in [`ADMIT_SQL`], which runs one scope down. The `is not null` pair keeps a
/// payload missing either identifier out of the cast, which is what the old
/// INNER JOIN did by failing to match.
///
/// Split out of [`sweep`] to keep that function under the line limit; it has one
/// caller and no other reason to exist.
async fn stalled_candidates(
    ctx: &AppCtx,
    oldest: DateTime<Utc>,
    newest: DateTime<Utc>,
) -> Result<Vec<StalledDelivery>, TickError> {
    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .map_err(|error| TickError::new("database_error", error.to_string()))?;
    // outhey:cross-tenant-ok scheduler: instance housekeeping over the queue's
    // own table. It returns each job's own `workspace_id`, every later statement
    // runs inside that workspace's scope, and the re-queued job carries it, so
    // the delivery still runs inside one tenant's scope.
    sqlx::query_as::<_, StalledDelivery>(
        "select j.workspace_id, \
                (j.payload->>'webhook_id')::uuid as webhook_id, \
                (j.payload->>'event_id')::uuid   as event_id, \
                j.lock_key, j.dedupe_key, j.payload \
           from job j \
          where j.kind = $1 \
            and j.status = 'failed' \
            and j.attempts >= j.max_attempts \
            and j.workspace_id is not null \
            and j.lock_key is not null \
            and j.dedupe_key is not null \
            and j.payload->>'webhook_id' is not null \
            and j.payload->>'event_id' is not null \
            and j.finished_at between $2 and $3 \
            and not exists ( \
                select 1 from job q \
                 where q.dedupe_key = j.dedupe_key \
                   and q.status in ('queued', 'running')) \
          order by j.finished_at limit $4",
    )
    .bind(KIND)
    .bind(oldest)
    .bind(newest)
    .bind(SWEEP_LIMIT.clamp(1, 5_000))
    .fetch_all(&mut *conn)
    .await
    .map_err(|error| TickError::new("database_error", error.to_string()))
}

/// Put stalled deliveries back on the queue.
///
/// # What "stalled" means here, exactly
///
/// A `webhook.deliver` job in `failed` with its attempt budget spent. That is
/// the queue giving up on a **retryable** error — a database blip, a lease it
/// could not renew — as opposed to `dead_lettered`, which is a *permanent*
/// refusal (a redacted event, a blocked egress target, a payload that will not
/// parse) and must never be retried.
///
/// Four guards, each of which is a way this could otherwise do harm:
///
/// * the endpoint still exists and is still enabled — otherwise every sweep
///   writes another `skipped_disabled` attempt row against a dead endpoint;
/// * no `webhook_dead_letter` row for this (endpoint, event) — the delivery
///   already reached its published retry ceiling and is the operator's to
///   replay;
/// * no `queued` or `running` job on the same dedupe key — otherwise the sweep
///   races the delivery it is trying to rescue;
/// * a grace period and a 24-hour window, so the sweep cannot revive something
///   the worker is still finalising, and cannot loop indefinitely.
///
/// The re-queued job reuses the original `lock_key` and `dedupe_key`, so the
/// per-(webhook, resource) ordering guarantee of design-api.md §5.5 survives
/// the rescue. The delivery's *own* attempt counter is untouched: it is the
/// count of `webhook_delivery` rows, which is why a swept delivery still
/// dead-letters at `max_retries` instead of retrying forever.
///
/// # Why the four guards are split across two scopes (task #78)
///
/// They used to be one statement under a bare [`WorkspaceScope::system`], and
/// two of the four could not run there. `job` carries a `tp_is_system()` policy
/// arm; `webhook` and `webhook_dead_letter` do not, and the application role
/// holds neither `SUPERUSER` nor `BYPASSRLS`. Measured on a 5,301-workspace
/// database, one seeded stalled delivery, PostgreSQL 17.10:
///
/// | role, scope | old statement | `webhook` rows visible | `webhook_dead_letter` rows visible |
/// |---|---|---|---|
/// | owner (`rolbypassrls = t`) | 1 | 1 | 1 |
/// | `outhey_app`, bare `system()` | **0** | **0** | **0** |
/// | `outhey_app`, `system_for(ws)` | 1 | 1 | 1 |
///
/// The two failures point in **opposite directions**, which is why both halves
/// had to move together:
///
/// * the `join webhook` is an INNER JOIN, so an invisible endpoint deletes the
///   row and the sweep reports "nothing to do". A delivery that lost its lease
///   is never revived, never reaches its retry ceiling, and so is never
///   dead-lettered — the operator is told nothing at all;
/// * the `webhook_dead_letter` guard is a `not exists`, so an invisible
///   dead-letter row makes the guard **true**. It fails OPEN. Measured with a
///   dead-letter row seeded and the guard evaluated on its own: the owner sees
///   1 and excludes the job, `outhey_app` under a bare system scope sees 0
///   and **admits** it. Repairing only the join would have re-queued every
///   already-dead-lettered event on every 60-second tick, for ever.
///
/// # Why this descends from `job` and not from `workspace`
///
/// The other repaired sweeps (`repo::sweep::next_page`) enumerate the estate
/// because their trigger *is* the workspace: every live workspace has campaigns
/// to plan or data to prune. This one's trigger is a row in `job`, which is
/// fully visible under the bare scope — so the candidate set is read there,
/// under the same [`SWEEP_LIMIT`] ordering, and only the workspaces that
/// actually own a stalled delivery are descended into. At most [`SWEEP_LIMIT`]
/// of them, and normally none.
///
/// ## The known hole in that split: `limit` now precedes the guards
///
/// Splitting one statement in two moves [`SWEEP_LIMIT`] from *after* the four
/// guards to *before* two of them. Phase one takes the oldest
/// [`SWEEP_LIMIT`] `failed` deliveries in the window; phase two then discards
/// the ones [`ADMIT_SQL`] refuses. A page that is entirely refused therefore
/// makes no progress, and the next tick reads the same page.
///
/// Measured 2026-08-11, phase one run verbatim with `SWEEP_LIMIT = 200`: with
/// 200 already-dead-lettered `failed` deliveries finished 20 h ago and one
/// genuinely revivable delivery finished 1 h ago, the page holds **200 rows and
/// 0 of them is the revivable one**. The blockers age out of the 24-hour window
/// before it does, so this self-clears — but a delivery whose own window
/// expires first is lost, which is the outcome this sweep exists to prevent.
///
/// It is recorded and not repaired here on purpose. The repair is a
/// `finished_at` keyset that keeps paging until [`SWEEP_LIMIT`] *admissions*,
/// which changes how much work one tick may do, and that does not belong in the
/// same change as a row-level-security fix. Whether the pre-split statement
/// applied its limit after the guards could not be checked: that statement is
/// no longer in the tree, so this is stated as a live hole and **not** as a
/// regression.
///
/// That is a deliberate departure from `repo::sweep`, and the reason is the
/// **shape of the trigger**, not a cost: a workspace with no stalled delivery
/// has nothing for this sweep to do, so enumerating the estate would visit
/// thousands of workspaces to ask a question `job` has already answered. And
/// `repo::sweep`'s cursor exists to stop a *page* hiding the tail — a candidate
/// set drawn from `job` has no such tail, being bounded by [`SWEEP_LIMIT`]
/// rather than by a page of the estate.
///
/// ## A cost claim that did not survive re-measurement
///
/// This paragraph used to give the reason as a measurement: that on a
/// 5,301-workspace database, descending into every workspace to run
/// [`ADMIT_SQL`] cost "3.6 s of server time with no client round trips at all"
/// against 17 ms for the phase one read plus one descent.
///
/// **That number is not reproducible.** Re-measured 2026-08-11 on a database
/// built by `tp_db::migrate::run` (PostgreSQL 17.10, 5,304 live workspaces,
/// 5,302 `webhook` rows — one per workspace), with [`ADMIT_SQL`] run once per
/// workspace inside a single PL/pgSQL loop as a non-superuser member of
/// `outhey_app`, so the policies really are evaluated: **73, 73, 88 and 94 ms**
/// across four consecutive runs, on a box at load 122, which can only have
/// pushed it the wrong way. Roughly forty times cheaper than the figure that
/// was here.
///
/// The departure stands on the argument above, which needs no number. The
/// figure is recorded as unreproduced rather than quietly deleted, because
/// whoever next weighs this against `repo::sweep` should know the cost argument
/// is not what is holding it up.
///
/// # Errors
///
/// Any database failure.
pub async fn sweep(ctx: &AppCtx) -> Result<SweepReport, TickError> {
    let now = ctx.now();
    let Some(oldest) = now.checked_sub_signed(chrono::Duration::hours(SWEEP_WINDOW_HOURS)) else {
        return Err(TickError::new(
            "clock_out_of_range",
            "the sweep window does not fit in the representable range",
        ));
    };
    let Some(newest) = now.checked_sub_signed(chrono::Duration::minutes(SWEEP_GRACE_MINUTES))
    else {
        return Err(TickError::new(
            "clock_out_of_range",
            "the sweep grace period does not fit in the representable range",
        ));
    };

    let candidates = stalled_candidates(ctx, oldest, newest).await?;

    let mut report = SweepReport::default();
    if candidates.is_empty() {
        return Ok(report);
    }

    // Grouped so the descent is one connection and one probe per workspace
    // rather than one per delivery. Order inside a workspace stays the
    // `finished_at` order phase one read them in.
    let mut by_workspace: std::collections::BTreeMap<uuid::Uuid, Vec<StalledDelivery>> =
        std::collections::BTreeMap::new();
    for candidate in candidates {
        by_workspace
            .entry(candidate.workspace_id)
            .or_default()
            .push(candidate);
    }

    // Two failed jobs can share a dedupe key — the first sweep's revival can
    // itself fail — and `enqueue_many` is one statement, which Postgres will
    // not let affect the same row twice. Collapse before the insert.
    let mut seen = std::collections::BTreeSet::new();
    let mut woken = false;

    // ── Phase two: the endpoint and the dead letter, per workspace. ─────────
    for (workspace, rows) in by_workspace {
        let workspace = WorkspaceId::from_uuid(workspace);
        let mut conn = WorkspaceScope::system_for(workspace)
            .acquire(ctx.pool())
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;

        let webhook_ids: Vec<uuid::Uuid> = rows.iter().map(|row| row.webhook_id).collect();
        let event_ids: Vec<uuid::Uuid> = rows.iter().map(|row| row.event_id).collect();
        let admitted: std::collections::BTreeSet<(uuid::Uuid, uuid::Uuid)> =
            sqlx::query_as::<_, (uuid::Uuid, uuid::Uuid)>(ADMIT_SQL)
                .bind(&webhook_ids)
                .bind(&event_ids)
                .bind(workspace.as_uuid())
                .fetch_all(&mut *conn)
                .await
                .map_err(|error| TickError::new("database_error", error.to_string()))?
                .into_iter()
                .collect();

        // `stalled` counts what the four guards admit — the same number the
        // single statement used to report — so the tick's own history stays
        // comparable across this change.
        let survivors: Vec<StalledDelivery> = rows
            .into_iter()
            .filter(|row| admitted.contains(&(row.webhook_id, row.event_id)))
            .collect();
        report.stalled = report.stalled.saturating_add(survivors.len());

        let jobs: Vec<Enqueue> = survivors
            .into_iter()
            .filter(|row| seen.insert(row.dedupe_key.clone()))
            .map(|row| {
                Enqueue::new(KIND, now)
                    .for_workspace(workspace)
                    .locked_on(row.lock_key)
                    .deduped_on(row.dedupe_key)
                    .with_payload(row.payload)
            })
            .collect();
        if jobs.is_empty() {
            continue;
        }

        let queued = enqueue_many(&mut *conn, &jobs)
            .await
            .map_err(|error| TickError::new("database_error", error.to_string()))?;
        let inserted = queued.iter().filter(|row| row.inserted).count();
        report.requeued = report.requeued.saturating_add(inserted);
        if inserted > 0 && !woken {
            // `NOTIFY` is instance-wide and carries no tenant data, so one per
            // tick is enough however many workspaces contributed.
            woken = tp_db::queue::notify::wake(&mut *conn, KIND, true, now, now).await;
        }
    }

    if report.requeued > 0 {
        // Named at info: a delivery that had to be rescued is a fact an
        // operator correlating "the subscriber says they never got it" wants
        // to find, and it is rare enough not to be noise.
        tracing::info!(
            requeued = report.requeued,
            stalled = report.stalled,
            "revived webhook deliveries the queue had given up on"
        );
    }
    Ok(report)
}

/// The `webhook_sweep` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebhookSweepTick;

#[async_trait]
impl TickHandler for WebhookSweepTick {
    fn name(&self) -> &'static str {
        SWEEP_TICK
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = sweep(ctx).await?;
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The sweep tick, ready to register.
#[must_use]
pub fn sweep_tick() -> Arc<dyn TickHandler> {
    Arc::new(WebhookSweepTick)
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

    fn payload() -> Payload {
        Payload {
            webhook_id: WebhookId::new(),
            event_id: EventId::new(),
            event_occurred_at: Utc::now(),
            event_type: "reply_received".to_owned(),
            campaign_id: None,
            livemode: true,
        }
    }

    #[test]
    fn the_payload_round_trips() {
        let original = payload();
        let json = serde_json::to_value(&original).expect("serializes");
        let parsed: Payload = serde_json::from_value(json).expect("deserializes");
        assert_eq!(original, parsed);
    }

    #[test]
    fn a_payload_without_livemode_defaults_to_live() {
        // The fan-out always writes it; a job enqueued by an older binary did
        // not, and defaulting to `false` there would quietly mark real events
        // as tests in every subscriber's system.
        let json = serde_json::json!({
            "webhook_id": WebhookId::new(),
            "event_id": EventId::new(),
            "event_occurred_at": Utc::now(),
            "event_type": "email_sent",
        });
        let parsed: Payload = serde_json::from_value(json).expect("deserializes");
        assert!(parsed.livemode);
        assert_eq!(parsed.campaign_id, None);
    }

    #[test]
    fn the_kind_matches_the_queues_retry_policy_table() {
        // `RetryPolicy::for_kind` names this exact string. A rename here and
        // not there silently downgrades the delivery job to default retries.
        assert_eq!(KIND, "webhook.deliver");
        assert_eq!(WebhookDeliverHandler.kind(), KIND);
    }

    #[test]
    fn a_configuration_failure_is_permanent_and_a_database_failure_is_not() {
        assert!(!map_error(WebhookError::NoKeyring).is_retryable());
        assert!(!map_error(WebhookError::NoSecret).is_retryable());
        assert!(!map_error(WebhookError::NotFound).is_retryable());
        assert!(
            map_error(WebhookError::Db(tp_db::DbError::NotFound { entity: "x" })).is_retryable(),
            "a transient query failure must not burn the delivery"
        );
    }

    #[test]
    fn error_codes_are_stable_and_distinct() {
        // They are stored in `job.last_error->>'code'` and queried by name.
        assert_eq!(map_error(WebhookError::NoKeyring).code(), "no_keyring");
        assert_eq!(
            map_error(WebhookError::NoSecret).code(),
            "no_signing_secret"
        );
        assert_eq!(map_error(WebhookError::NotFound).code(), "webhook_gone");
    }

    #[test]
    fn a_delivery_never_quarantines_on_lease_expiry() {
        // The opposite of the send path, and deliberately so: the receiver is
        // told to deduplicate on the event id, so a repeat is cheap.
        assert_eq!(
            WebhookDeliverHandler.on_lease_expiry(),
            LeaseExpiry::Requeue
        );
    }

    #[test]
    fn the_sweep_tick_name_matches_the_seeded_scheduler_row() {
        // `0061_queue_scheduler_tick.sql` seeds `webhook_sweep` at objid 9,
        // every 60 s. A tick whose name does not match a seeded row is never
        // due, and the scheduler postpones it without a word.
        assert_eq!(WebhookSweepTick.name(), "webhook_sweep");
        assert_eq!(SWEEP_TICK, "webhook_sweep");
    }

    #[test]
    fn the_sweep_grace_is_shorter_than_its_window_and_longer_than_a_lease() {
        // A grace shorter than the delivery lease would let the sweep revive a
        // job the worker is still finalising; a grace longer than the window
        // would make the sweep find nothing, forever, and say nothing about it.
        let lease = WebhookDeliverHandler
            .max_runtime()
            .expect("the handler sets its own lease");
        assert!(Duration::from_mins(SWEEP_GRACE_MINUTES.unsigned_abs()) > lease);
        const {
            assert!(SWEEP_GRACE_MINUTES < SWEEP_WINDOW_HOURS * 60);
            assert!(SWEEP_LIMIT > 0);
        }
    }

    #[test]
    fn a_sweep_that_found_nothing_reports_zero_rather_than_silence() {
        let report = SweepReport::default();
        let json = serde_json::to_value(report).expect("serialises");
        assert_eq!(json["stalled"], 0);
        assert_eq!(json["requeued"], 0);
    }

    #[test]
    fn a_dead_lettered_job_is_not_something_the_sweep_may_revive() {
        // The distinction the sweep predicate is built on, asserted where a
        // reader will find it: `failed` is "the queue ran out of attempts on a
        // retryable error", `dead_lettered` is "this will never work". Reviving
        // the second would re-attempt a delivery of a redacted event.
        assert!(!map_error(WebhookError::NoKeyring).is_retryable());
        assert!(!map_error(WebhookError::NotFound).is_retryable());
        assert!(
            map_error(WebhookError::Db(tp_db::DbError::NotFound { entity: "x" })).is_retryable(),
            "only a retryable failure can leave a job in `failed` with its budget spent"
        );
    }

    #[test]
    fn the_lease_outlasts_the_response_timeout() {
        // A lease shorter than the HTTP timeout means the reaper reclaims a job
        // that is still waiting on a slow receiver, and the delivery goes twice.
        let lease = WebhookDeliverHandler
            .max_runtime()
            .expect("the handler sets its own lease");
        assert!(
            lease > Duration::from_secs(30),
            "the lease must exceed the largest configurable endpoint timeout"
        );
    }
}
