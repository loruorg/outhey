//! `outhey worker` — the scheduler and the worker pool, without HTTP.
//!
//! # What is here, and what is not
//!
//! [`supervise`] runs two things concurrently:
//!
//! * [`tp_app::jobs::worker::WorkerPool`] — the claim/dispatch/finalise loop,
//!   which owns leases, fencing, retry and drain, and keeps `/readyz`'s worker
//!   heartbeat fresh.
//! * [`tp_app::scheduler`]'s tick registry — the periodic work that is not
//!   triggered by a queued job: queue-lease reaping, queue archival, partition
//!   maintenance, analytics rollups and protection evaluation.
//!
//! Both were written in full by earlier packages and neither was ever started.
//! The supervisor previously only heartbeat, which made a build that executed
//! nothing look identical to an idle one. The consequences were not subtle: no
//! lease reaping means a worker that dies mid-job holds that job forever, and no
//! partition maintenance means the next month's partitions are never created.
//!
//! # What this supervisor still does not run: IMAP IDLE
//!
//! `docs/architecture.md` describes IDLE as the low-latency inbound path, and
//! `tp_app::services::imap` implements its lease accounting, its per-process
//! watcher ceiling and its enqueue. **Nothing constructs an `IdleSupervisor`,
//! here or anywhere else in the workspace** — no watcher task is spawned, so no
//! socket is ever opened and `dispatch` is never called. That is stated rather
//! than quietly worked around: the `mailbox_sync` tick registered below is the
//! *correctness floor*, not a replacement, and it queues the identical job so
//! that driving the supervisor later adds latency headroom without duplicating
//! a fetch. Until then, inbound latency is one poll interval, not seconds.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tp_app::AppCtx;
use tp_app::jobs::alert_evaluate::ProtectionEvaluateTick;
use tp_app::jobs::analytics_rollup::AnalyticsRollupTick;
use tp_app::jobs::usage_rollup::{
    BillingReconcileTick, CreditReservationSweepTick, StripeEventSweepTick, StripeMeterShipTick,
    UsageCloseHourTick,
};
use tp_app::jobs::worker::WorkerPool;
use tp_app::scheduler::tick::{Scheduler, TickRegistry};

/// The worker supervisor: the job pool and the scheduler, together.
///
/// Runs until the token is cancelled. In-flight jobs run to completion —
/// a job interrupted mid-SMTP manufactures exactly the indeterminate state
/// design-backend.md §9.4 exists to avoid — which `WorkerPool::run` handles in
/// its own drain.
pub(crate) async fn supervise(ctx: AppCtx, shutdown: CancellationToken) {
    let pool = WorkerPool::new(ctx.clone(), shutdown.clone());
    let worker_id = uuid::Uuid::new_v4();
    let scheduler = Scheduler::new(ctx.clone(), tick_registry(worker_id), shutdown.clone());

    tracing::info!(
        concurrency = ctx.config().worker.concurrency,
        kinds = ?ctx.jobs().kinds(),
        ticks = ?scheduler.names(),
        "worker supervisor started"
    );
    log_unimplemented_ticks();

    // Both loops own their own cancellation, so joining them is enough: neither
    // returns until the token fires and its in-flight work has drained.
    tokio::join!(pool.run(), scheduler.run());

    tracing::info!("worker supervisor stopped");
}

/// Every periodic tick this build runs.
///
/// `with_queue_maintenance` supplies the three that protect the queue itself:
/// lease reaping, archival and partition maintenance. None of them are optional
/// — without reaping, a worker that dies mid-job holds that job until a human
/// notices; without partition maintenance, next month's partitions never exist
/// and inserts start failing.
fn tick_registry(worker_id: uuid::Uuid) -> TickRegistry {
    let mut registry = TickRegistry::with_queue_maintenance();

    // `register` only fails on a duplicate name, and these two are distinct from
    // the maintenance set and from each other. Logged rather than ignored so a
    // future rename cannot silently drop a tick.
    if let Err(error) = registry.register(Arc::new(AnalyticsRollupTick::default())) {
        tracing::error!(%error, "analytics rollup tick was not registered");
    }
    if let Err(error) = registry.register(Arc::new(ProtectionEvaluateTick)) {
        tracing::error!(%error, "protection evaluation tick was not registered");
    }
    // Retention. Without it the disk grows forever and the plan's data-retention
    // column is decoration. It drops whole partitions rather than deleting rows,
    // which is why it can afford to run hourly on a busy instance.
    if let Err(error) = registry.register(tp_app::jobs::retention::tick()) {
        tracing::error!(%error, "retention prune tick was not registered");
    }

    // ── Metering and billing (WP-11) ────────────────────────────────────────
    //
    // The first two run on **every** instance. `usage_close_hour` is what makes
    // the analytics surface's hourly series correct, and the reservation sweeper
    // is crash recovery for a counter an operator can see; neither makes an
    // outbound request, and neither queues anything to Stripe.
    //
    // The last two carry `requires_flag = 'TP_BILLING_ENABLED'` in
    // `scheduler_tick`, so on a self-hosted install the scheduler postpones them
    // without ever calling the handler — and each also refuses on its own, so
    // the guard survives whichever half a future refactor removes first.
    if let Err(error) = registry.register(Arc::new(UsageCloseHourTick)) {
        tracing::error!(%error, "usage roll-up tick was not registered");
    }
    if let Err(error) = registry.register(Arc::new(CreditReservationSweepTick)) {
        tracing::error!(%error, "credit reservation sweep was not registered");
    }
    if let Err(error) = registry.register(Arc::new(StripeMeterShipTick::new(worker_id))) {
        tracing::error!(%error, "Stripe meter shipper was not registered");
    }
    if let Err(error) = registry.register(Arc::new(BillingReconcileTick)) {
        tracing::error!(%error, "billing reconciliation tick was not registered");
    }
    // The backstop for a webhook whose processing job was lost. Without it an
    // event that arrived and was persisted — then lost its job to a killed
    // worker or a deploy — sits unfinished forever, and the payment or
    // cancellation it carries never takes effect. `billing_reconcile` above is
    // not this: it compares usage-metric peaks and never reads `stripe_event`.
    if let Err(error) = registry.register(Arc::new(StripeEventSweepTick)) {
        tracing::error!(%error, "Stripe event sweep tick was not registered");
    }

    // ── The campaign planner ────────────────────────────────────────────────
    //
    // The tick that makes campaigns advance. Its `scheduler_tick` row has been
    // seeded since 0061 with nothing answering to the name, and the scheduler
    // skips-and-postpones an unhandled tick by design — so an instance looked
    // healthy, claimed jobs and never moved a campaign out of `scheduled`.
    // Without this line `campaign.tick` has no producer and the send path has
    // no input.
    if let Err(error) =
        registry.register(tp_app::jobs::send_email::campaign_tick::campaign_plan::tick())
    {
        tracing::error!(%error, "campaign planning tick was not registered");
    }
    // Stalled webhook deliveries. Without it a database blip during delivery
    // loses a subscriber's event with no dead-letter row to replay from.
    if let Err(error) = registry.register(tp_app::jobs::webhook_deliver::sweep_tick()) {
        tracing::error!(%error, "webhook sweep tick was not registered");
    }
    // Warmup pairings. Without it `warmup.plan` has no producer and every
    // enrolled mailbox sits at ramp day one forever.
    if let Err(error) = registry.register(tp_app::jobs::warmup_send::pair_tick()) {
        tracing::error!(%error, "warmup pairing tick was not registered");
    }
    // ── The inbound producer ────────────────────────────────────────────────
    //
    // The counterpart of `campaign_plan` for receiving. `mailbox.sync` had no
    // producer at all: `services::imap::IdleSupervisor::dispatch` is the only
    // thing that enqueues one, and **nothing in this workspace constructs an
    // IdleSupervisor** — the IDLE path is written, tested and dormant. So no
    // `mailbox.sync` was ever queued, nothing fetched a message, and every
    // consumer downstream sat idle: no reply reached the unified inbox, the DSN
    // gate saw no asynchronous bounces, and ARF complaints arrived down the
    // same dead pipe.
    //
    // This tick is the correctness floor rather than a rival to IDLE. It queues
    // the same job with the same lock and dedupe keys, so when a watcher is
    // eventually driven it becomes the low-latency path and the two collapse
    // onto one queued job instead of fetching a folder twice.
    if let Err(error) = registry.register(tp_app::scheduler::mailbox_sync::tick()) {
        tracing::error!(%error, "mailbox sync tick was not registered");
    }

    // ── The ramp's producer ─────────────────────────────────────────────────
    //
    // The same defect again, one table over. `mailbox_allowance` has exactly
    // one writer — `repo::mailbox::upsert_allowance` — reachable through
    // exactly one caller, `MailboxService::recompute_allowance`, and nothing
    // called *that*. The table was empty on every instance that has ever run,
    // and every reader took the empty table as a fact rather than an absence:
    // `accrued_ramp_days` returned 0 for every mailbox for ever, so every ramp
    // sat on day 1; the `days_warming` readiness gate read `0 of 14` and could
    // never clear; the capacity planner found no ramp shape for anybody.
    //
    // Note what this does not do: the ramp never gated sending, and still does
    // not. The send path's ceiling is `mailbox.daily_campaign_limit`, and the
    // per-day read of this table has no caller at all. This tick makes the
    // ramp, the readiness gate and the capacity projection describe something
    // the system actually does, rather than an intent it never carried out.
    if let Err(error) = registry.register(tp_app::scheduler::mailbox_allowance::tick()) {
        tracing::error!(%error, "mailbox allowance tick was not registered");
    }

    // Notification routing and the quiet-hours digest. Without it the
    // protection system pauses a campaign and tells nobody: the incident row is
    // written and nothing reads it back out to a person. It is also what makes
    // quiet hours a delay rather than a discard — everything held is flushed
    // here when the window ends.
    if let Err(error) = registry.register(tp_app::jobs::notification_digest::tick()) {
        tracing::error!(%error, "notification digest tick was not registered");
    }

    registry
}

/// Ticks that `0061_queue_scheduler_tick.sql` seeds and this build does not
/// implement.
///
/// Migrations are forward-only, so the rows cannot be removed; and the
/// scheduler postpones an unhandled tick without a word, which is exactly how
/// `campaign_plan` stayed invisible. Naming them here makes the omission a
/// reviewable list instead of an absence, and [`log_unimplemented_ticks`] says
/// so once per process.
///
/// `report_schedule` is unimplemented because **nothing can produce its
/// input**: no repo, service or route in this workspace writes
/// `scheduled_report`, so a handler would sweep a table nothing on this
/// instance can fill. When the reporting subsystem lands, its package removes
/// the name from here and registers a handler — and the test below makes that a
/// compile-visible edit rather than something a reviewer has to notice.
///
/// `notification_digest` left this list when the notification subsystem landed:
/// `tp_app::services::notification` writes `notification_channel` and
/// `notification_policy`, and `tp_app::jobs::notification_digest` is the
/// handler.
const UNIMPLEMENTED_TICKS: &[&str] = &["report_schedule"];

/// Say once, at boot, which seeded ticks this build will not run.
fn log_unimplemented_ticks() {
    if UNIMPLEMENTED_TICKS.is_empty() {
        return;
    }
    // Once per process, at warn: an operator reading the boot banner learns
    // which rows in `scheduler_tick` will sit at their interval doing nothing.
    // Repeating it per interval would be 1 440 lines a day for a feature that
    // does not exist, which trains people to ignore warnings.
    tracing::warn!(
        ticks = ?UNIMPLEMENTED_TICKS,
        "these scheduler_tick rows have no handler in this build and will be postponed unread; \
         nothing on this instance can write their input tables yet"
    );
}

/// Run workers without the HTTP server.
pub(crate) fn execute(effective: crate::config::Effective) -> anyhow::Result<i32> {
    super::run::execute(effective, tp_db::Roles::WORKER)
}

#[cfg(test)]
mod tests {
    use super::{UNIMPLEMENTED_TICKS, log_unimplemented_ticks, tick_registry};

    /// Every periodic tick this build runs, by exact name.
    ///
    /// The names must match `scheduler_tick.name` in `0061_queue_scheduler_tick.sql`
    /// exactly: the scheduler finds due work by joining that table against this
    /// registry, so a name present on only one side is a tick that never runs.
    /// `register` above only *logs* a failure — deliberately, so one bad tick
    /// cannot stop a worker booting — which means a duplicate or a rename is
    /// invisible at runtime. This test is where it becomes visible instead.
    const EXPECTED_TICKS: &[&str] = &[
        // Queue self-maintenance, from `TickRegistry::with_queue_maintenance`.
        "queue_reaper",
        "queue_archive",
        "partition_maintenance",
        // The campaign planner. Without it `campaign.tick` has no producer,
        // nothing enqueues a send, and a running instance advances nothing.
        "campaign_plan",
        // Analytics and protection.
        "analytics_rollup",
        "protection_evaluate",
        // Data lifecycle.
        "retention_prune",
        // Outbound webhooks: revives deliveries the queue gave up on.
        "webhook_sweep",
        // Warmup: without it `warmup.plan` has no producer and every enrolled
        // mailbox stays at ramp day one.
        "warmup_pair",
        // Inbound: without it `mailbox.sync` has no producer, nothing fetches a
        // message, and the product can send and can never receive.
        "mailbox_sync",
        // The ramp: without it nothing writes `mailbox_allowance`, so
        // `accrued_ramp_days` is 0 for every mailbox for ever, every ramp sits
        // on day 1 and the `days_warming` readiness gate can never clear.
        "mailbox_allowance",
        // Notifications: routes new incidents to a person and flushes what
        // quiet hours held. Without it an auto-pause is silent.
        "notification_digest",
        // Metering and billing. The last two carry `requires_flag =
        // 'TP_BILLING_ENABLED'` in the table and are postponed unread on a
        // self-hosted instance; they are still registered on every build.
        "usage_close_hour",
        "credit_reservation_sweep",
        "stripe_meter_ship",
        "billing_reconcile",
        // The webhook backstop. Without it a `stripe_event` row whose job was
        // lost is never retried by anything: `billing_reconcile` above only
        // compares usage-metric peaks and never reads that table.
        "stripe_event_sweep",
    ];

    /// Every row seeded into `scheduler_tick`, by exact name.
    ///
    /// All but the last come from `0061_queue_scheduler_tick.sql`.
    /// `mailbox_sync` is seeded by `0184_mailbox_sync_tick.sql`, because
    /// migrations are forward-only and 0061 shipped before the inbound path
    /// existed; [`the_inbound_producer_is_seeded_by_its_own_migration`] checks
    /// that row against the file rather than trusting this list.
    ///
    /// The schema is the authority on which ticks the product has; this build
    /// either implements a seeded tick or admits it in [`UNIMPLEMENTED_TICKS`].
    /// Asserting the partition against this list in both directions is what
    /// turns "a tick nobody registered" — the defect `campaign_plan` was — into
    /// a failing test rather than an instance that looks healthy and does
    /// nothing.
    const SEEDED_TICKS: &[&str] = &[
        "campaign_plan",
        "queue_reaper",
        "queue_archive",
        "partition_maintenance",
        "analytics_rollup",
        "usage_close_hour",
        "stripe_meter_ship",
        "retention_prune",
        "webhook_sweep",
        "report_schedule",
        "credit_reservation_sweep",
        "billing_reconcile",
        "protection_evaluate",
        "warmup_pair",
        "notification_digest",
        // 0184.
        "mailbox_sync",
        // 0204.
        "mailbox_allowance",
        // 0203.
        "stripe_event_sweep",
    ];

    fn names() -> Vec<&'static str> {
        tick_registry(uuid::Uuid::nil()).names()
    }

    #[test]
    fn every_expected_tick_is_registered() {
        let registered = names();
        for expected in EXPECTED_TICKS {
            assert!(
                registered.contains(expected),
                "the `{expected}` tick is not registered; this build would never run that \
                 periodic work. Registered: {registered:?}"
            );
        }
    }

    #[test]
    fn no_tick_is_registered_without_being_declared_here() {
        let registered = names();
        for name in &registered {
            assert!(
                EXPECTED_TICKS.contains(name),
                "the `{name}` tick is registered but not listed in EXPECTED_TICKS"
            );
        }
        assert_eq!(
            registered.len(),
            EXPECTED_TICKS.len(),
            "a tick was dropped: `register` logs a duplicate rather than failing, so a \
             short registry is how that shows up. Registered: {registered:?}"
        );
    }

    #[test]
    fn registering_twice_would_be_caught() {
        // Guards the guard: if `names()` ever stopped reflecting reality, the
        // two tests above would pass vacuously.
        assert!(!names().is_empty());
    }

    #[test]
    fn every_registered_tick_has_a_seeded_row_to_be_due_from() {
        // The direction that catches a typo in a handler's `name()`: a tick
        // whose name is not in `scheduler_tick` is never due, and the scheduler
        // never says so because it never sees it at all.
        for name in names() {
            assert!(
                SEEDED_TICKS.contains(&name),
                "the `{name}` tick has no row in 0061_queue_scheduler_tick.sql, so it would \
                 never become due and nothing would report that"
            );
        }
    }

    #[test]
    fn every_seeded_tick_is_either_implemented_or_admitted() {
        // The direction that catches the defect this package fixes:
        // `campaign_plan` was seeded, unhandled, and silently postponed once a
        // minute forever. A seeded name must now be in exactly one of the two
        // lists, so switching a tick on — or leaving it off — is a visible edit.
        for seeded in SEEDED_TICKS {
            let implemented = EXPECTED_TICKS.contains(seeded);
            let admitted = UNIMPLEMENTED_TICKS.contains(seeded);
            assert!(
                implemented || admitted,
                "`{seeded}` is seeded in scheduler_tick but this build neither registers a \
                 handler for it nor lists it in UNIMPLEMENTED_TICKS; it would be postponed \
                 unread and nothing would say so"
            );
            assert!(
                !(implemented && admitted),
                "`{seeded}` is both registered and declared unimplemented"
            );
        }
        assert_eq!(
            EXPECTED_TICKS.len() + UNIMPLEMENTED_TICKS.len(),
            SEEDED_TICKS.len(),
            "the two lists must partition the seeded set exactly; a name in neither is a tick \
             that runs nowhere, and a name in both is a contradiction"
        );
    }

    #[test]
    fn the_campaign_planner_is_registered_because_nothing_else_enqueues_a_campaign_tick() {
        // The single most consequential line in this file. `campaign.tick` has
        // exactly one producer; without it the send path has no input and a
        // healthy-looking instance never advances a campaign.
        assert!(names().contains(&"campaign_plan"));
    }

    #[test]
    fn the_inbound_producer_is_registered_because_nothing_else_enqueues_a_mailbox_sync() {
        // The receiving half of the line above. `mailbox.sync` has exactly one
        // producer in this build: `services::imap::IdleSupervisor::dispatch`
        // is the only other code that enqueues one, and nothing constructs an
        // IdleSupervisor, so without this tick the product can send and can
        // never receive — no reply, no asynchronous bounce, no ARF complaint.
        assert!(names().contains(&"mailbox_sync"));
    }

    #[test]
    fn every_later_producer_is_seeded_by_its_own_migration() {
        // 0061 shipped before the inbound path, the allowance table and the
        // webhook backstop existed, and migrations are forward-only, so these
        // three names are the entries in SEEDED_TICKS that are not in 0061.
        // Checked against the files so the list cannot drift into claiming a
        // row that no migration writes — a tick with no row is never due, and
        // nothing reports that.
        let inbound = include_str!("../../migrations/0184_mailbox_sync_tick.sql");
        assert!(inbound.contains("('mailbox_sync'"));
        let allowance = include_str!("../../migrations/0204_mailbox_allowance_tick.sql");
        assert!(allowance.contains("('mailbox_allowance'"));
        let sweep = include_str!("../../migrations/0203_stripe_event_sweep_tick.sql");
        assert!(sweep.contains("('stripe_event_sweep'"));
        let original = include_str!("../../migrations/0061_queue_scheduler_tick.sql");
        for name in SEEDED_TICKS {
            let row = format!("('{name}'");
            assert!(
                original.contains(&row)
                    || inbound.contains(&row)
                    || allowance.contains(&row)
                    || sweep.contains(&row),
                "`{name}` is listed as seeded but no migration writes that row"
            );
        }
    }

    #[test]
    fn the_webhook_backstop_is_registered_because_nothing_else_retries_a_lost_event() {
        // `repo::billing::pending_events` had zero production callers, so an
        // event that arrived, was persisted, and then lost its job — a worker
        // killed mid-flight, a deploy at the wrong second — sat in the table
        // for ever and the payment or cancellation it carried never took
        // effect. `billing_reconcile` is not this tick: it pages workspaces and
        // compares per-metric usage peaks, and never reads `stripe_event`.
        assert!(names().contains(&"stripe_event_sweep"));
        assert!(names().contains(&"billing_reconcile"));
    }

    #[test]
    fn the_ramp_producer_is_registered_because_nothing_else_writes_mailbox_allowance() {
        // `repo::mailbox::upsert_allowance` is the table's only writer and
        // `MailboxService::recompute_allowance` its only caller. Without this
        // tick that caller has no caller, the table stays empty, and every
        // reader treats the emptiness as a measurement: ramp day 1 for ever and
        // a `days_warming` gate stuck at `0 of 14`.
        assert!(names().contains(&"mailbox_allowance"));
    }

    #[test]
    fn no_two_ticks_share_an_advisory_lock_objid() {
        // The `unique` constraint on `scheduler_tick.advisory_lock_objid` makes
        // a collision a failed migration, but only once someone runs it. A
        // duplicate literal is cheaper to catch here: two ticks on one objid
        // serialise against each other, so the second is skipped every time the
        // first is running and its work silently halves in frequency.
        let files = [
            include_str!("../../migrations/0061_queue_scheduler_tick.sql"),
            include_str!("../../migrations/0184_mailbox_sync_tick.sql"),
            include_str!("../../migrations/0204_mailbox_allowance_tick.sql"),
            include_str!("../../migrations/0203_stripe_event_sweep_tick.sql"),
        ];
        let mut objids: Vec<&str> = Vec::new();
        for file in files {
            for line in file.lines() {
                // The seed rows are `('name', objid, interval, flag)`.
                let Some(rest) = line.trim().strip_prefix("('") else {
                    continue;
                };
                let Some((_, after_name)) = rest.split_once("',") else {
                    continue;
                };
                let Some(objid) = after_name.split(',').next() else {
                    continue;
                };
                objids.push(objid.trim());
            }
        }
        assert!(
            objids.len() >= SEEDED_TICKS.len(),
            "the objid scan found {} rows for {} seeded ticks; the parse has drifted from the \
             migration format and this test is no longer checking anything",
            objids.len(),
            SEEDED_TICKS.len()
        );
        let mut seen: Vec<&str> = Vec::new();
        for objid in objids {
            assert!(
                !seen.contains(&objid),
                "advisory_lock_objid {objid} is seeded twice; two ticks sharing a lock \
                 serialise against each other"
            );
            seen.push(objid);
        }
    }

    #[test]
    fn an_unimplemented_tick_is_named_rather_than_merely_absent() {
        assert!(!UNIMPLEMENTED_TICKS.is_empty() || EXPECTED_TICKS.len() == SEEDED_TICKS.len());
        for name in UNIMPLEMENTED_TICKS {
            assert!(
                SEEDED_TICKS.contains(name),
                "`{name}` is declared unimplemented but is not seeded; delete the entry"
            );
        }
        // Cheap, but it is the only thing that proves the boot-time notice is
        // reachable rather than dead code behind an empty list.
        log_unimplemented_ticks();
    }
}
