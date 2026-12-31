//! Background jobs share one registry so a duplicate handler fails at startup.

use anyhow::{Context as _, Result};
use tp_app::jobs::JobRegistry;
use tp_app::jobs::{
    analytics_rollup, complaint_ingest, dns_check, export, gdpr_erase, lead_enrich, lead_import,
    lead_verify, mailbox_probe, mailbox_sync, reply_ingest, report_ingest, retention, send_email,
    usage_rollup, warmup_send, webhook_deliver,
};
// The campaign tick and the pre-flight clearance handler are submodules of the
// send path rather than siblings, because all three share its sending policy.
use tp_app::jobs::send_email::{campaign_tick, preflight};

/// Build the registry for this process.
///
/// `worker_id` identifies this process in the send path's fencing token: a send
/// claimed by a worker that later stalls must not be resumable by a different
/// worker without the fence advancing, or the same message goes out twice.
pub(crate) fn registry(worker_id: uuid::Uuid) -> Result<JobRegistry> {
    let mut registry = JobRegistry::new();

    // ── Deliverability infrastructure ───────────────────────────────────────
    registry
        .register(dns_check::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering dns_check")?;
    registry
        .register(mailbox_probe::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering mailbox_probe")?;
    registry
        .register(report_ingest::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering report_ingest")?;

    for handler in warmup_send::handlers() {
        registry
            .register(handler)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .context("registering warmup handlers")?;
    }

    // ── The send path ───────────────────────────────────────────────────────
    registry
        .register(std::sync::Arc::new(send_email::SendEmailHandler::new(
            worker_id,
        )))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering send_email")?;
    registry
        .register(std::sync::Arc::new(campaign_tick::CampaignTickHandler))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering campaign_tick")?;
    registry
        .register(std::sync::Arc::new(preflight::PreflightHandler))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering preflight")?;

    // ── Lead pipeline ───────────────────────────────────────────────────────
    registry
        .register(std::sync::Arc::new(lead_import::LeadImportHandler))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering lead_import")?;
    registry
        .register(std::sync::Arc::new(lead_verify::LeadVerifyHandler::new(
            lead_verify::AdapterRegistry::with_dns(),
        )))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering lead_verify")?;
    registry
        .register(std::sync::Arc::new(lead_enrich::LeadEnrichHandler::new(
            lead_enrich::EnrichmentRegistry::with_hubspot(),
        )))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering lead_enrich")?;

    // ── Inbound ─────────────────────────────────────────────────────────────
    //
    // Resolve keys inside the job so workspace changes take effect without a restart.
    let replies = std::sync::Arc::new(tp_app::services::ai::replies::OpenRouter);
    reply_ingest::register(&mut registry, Some(replies.clone()), Some(replies))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering inbound reply handlers")?;

    // The IMAP fetch itself — the first link in that chain, and the one that
    // was missing. `mailbox.sync` was enqueued in one place and handled in
    // none, so the rows sat in `job` unclaimed and everything registered above
    // had no input: no reply reached the inbox, the DSN gate saw no
    // asynchronous bounce, and `complaint.ingest` waited on ARF reports that
    // arrive down the same pipe. Its producer is the `mailbox_sync` scheduler
    // tick in `cli::worker`, which is asserted there in both directions.
    mailbox_sync::register(&mut registry)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering mailbox_sync")?;

    // Abuse feedback, deliberately separate from reply ingestion. An ARF report
    // arrives down the same IMAP pipe as a reply and is not one: it must never
    // open a thread or be classified by a model, and it must suppress the
    // reporting address whether or not either of those is working.
    //
    // Registered here because it was written and left unregistered — a handler
    // nothing can reach is this codebase's most-repeated defect, and a complaint
    // that never runs is a suppression a recipient asked for and did not get.
    complaint_ingest::register(&mut registry)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering complaint_ingest")?;

    // ── Outbound webhooks ───────────────────────────────────────────────────
    registry
        .register(webhook_deliver::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering webhook_deliver")?;

    // ── Analytics ───────────────────────────────────────────────────────────
    registry
        .register(std::sync::Arc::new(analytics_rollup::AnalyticsBackfillJob))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering analytics_backfill")?;

    // ── Data lifecycle ──────────────────────────────────────────────────────
    //
    // Compliance surface, not features. An instance that never runs these is an
    // instance whose disk fills, whose retention promise is decorative, and
    // whose erasure endpoint returns 202 for work nobody does.
    registry
        .register(retention::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering retention_prune")?;
    registry
        .register(export::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering export")?;
    registry
        .register(gdpr_erase::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering gdpr_erase")?;

    // ── Billing ─────────────────────────────────────────────────────────────
    //
    // Registered unconditionally and **inert unless `TP_BILLING_ENABLED=true`**:
    // the handler's first act is to ask the billing service whether it is on,
    // and to fail permanently if not. A registry whose contents depend on an
    // environment variable read at startup is a registry where "why did this
    // job never run" has two possible answers instead of one.
    registry
        .register(usage_rollup::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering billing.stripe_event")?;

    registry
        .register(tp_app::jobs::automation_run::handler())
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("registering reply automations")?;
    Ok(registry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build() -> JobRegistry {
        registry(uuid::Uuid::nil()).expect("the shipped registry must build")
    }

    #[test]
    fn the_registry_builds_without_duplicate_kinds() {
        let registry = build();
        assert!(
            !registry.is_empty(),
            "a build that registers nothing runs no background work at all"
        );
    }

    /// Every job kind this build is expected to run, by exact name.
    ///
    /// A queued job names its handler by this string. A rename on either side
    /// alone means rows pile up in `job` forever with nothing that claims them
    /// — no error, no log line, just work that silently never happens. So the
    /// names are asserted literally here, and the set is asserted to be
    /// *exactly* this list rather than a subset: adding a handler without
    /// admitting it here fails the build, which is the only way a reviewer
    /// reliably learns that a new background behaviour was switched on.
    const EXPECTED_KINDS: &[&str] = &[
        // ── The send path ───────────────────────────────────────────────────
        "send.email",
        "campaign.tick",
        "campaign.preflight",
        // ── Deliverability infrastructure ───────────────────────────────────
        "dns.check",
        "mailbox.probe",
        "report.ingest",
        "warmup.plan",
        "warmup.deliver",
        "automation.run",
        "warmup.rescue",
        // ── Lead pipeline ───────────────────────────────────────────────────
        "lead_import",
        "lead_verify",
        "lead_enrich",
        // ── Inbound ─────────────────────────────────────────────────────────
        //
        // The fetch. Enqueued by the `mailbox_sync` scheduler tick and, when a
        // watcher is driven, by `services::imap`; unregistered it was the
        // reason nothing downstream of it ever ran.
        "mailbox.sync",
        "inbox.ingest",
        "inbox.classify",
        "agent.draft",
        //
        // Abuse feedback. Unregistered, a complaint is a suppression a
        // recipient explicitly asked for and did not get — and the complaint
        // rate a protection rule reads stays at zero while the domain burns.
        "complaint.ingest",
        // ── Outbound webhooks ───────────────────────────────────────────────
        "webhook.deliver",
        // ── Analytics ───────────────────────────────────────────────────────
        "analytics.backfill",
        // ── Data lifecycle ──────────────────────────────────────────────────
        //
        // An unregistered erasure handler means `POST /gdpr/subject_requests`
        // returns 202 for work nobody does.
        "retention.prune",
        "export.workspace",
        "gdpr.erase",
        // ── Billing ─────────────────────────────────────────────────────────
        //
        // Registered on every build. On a self-hosted instance the handler
        // refuses immediately because billing is off; that refusal is the
        // behaviour under test elsewhere, not an excuse to leave it unwired.
        "billing.stripe_event",
    ];

    #[test]
    fn every_expected_kind_is_registered() {
        // This is the regression guard for the defect this module fixes. If a
        // future refactor drops the wiring, the binary must fail a test rather
        // than start up quietly and never send anything.
        // Exact kinds, not substrings: a substring match would keep passing if
        // a handler were renamed, which is precisely the drift this guards.
        let kinds = build().kinds();
        for required in EXPECTED_KINDS {
            assert!(
                kinds.contains(required),
                "`{required}` is not registered; this build would silently skip that work. Registered: {kinds:?}"
            );
        }
    }

    #[test]
    fn no_kind_is_registered_without_being_declared_here() {
        let kinds = build().kinds();
        for kind in &kinds {
            assert!(
                EXPECTED_KINDS.contains(kind),
                "`{kind}` is registered but not listed in EXPECTED_KINDS. Add it there, so \
                 turning on a new background behaviour is a visible edit rather than a \
                 side effect."
            );
        }
        assert_eq!(
            kinds.len(),
            EXPECTED_KINDS.len(),
            "the registry and EXPECTED_KINDS disagree on size"
        );
    }

    #[test]
    fn every_registered_kind_is_unique() {
        let kinds = build().kinds();
        let mut sorted = kinds.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            kinds.len(),
            "duplicate job kind: two handlers would race for the same jobs"
        );
    }
}
