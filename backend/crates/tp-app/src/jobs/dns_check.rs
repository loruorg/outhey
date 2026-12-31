//! Re-evaluate SPF/DKIM/DMARC/MTA-STS for one domain.
//!
//! The handler is deliberately thin: the whole of the decision lives in
//! [`crate::services::domain`], which is pure and testable, and this file is
//! the queue's adapter onto it.
//!
//! # Why the resolver is built per job rather than held
//!
//! A `DnsChecker` owns UDP sockets. Holding one in `AppCtx` would mean building
//! it at startup and failing the whole process when a resolver is unreachable —
//! but a resolver being unreachable is exactly the transient condition this job
//! is supposed to survive. Built here, it is a retryable failure with a name.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{DomainId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::services::domain::{self, DomainService};

/// The `job.kind` this handler claims.
pub const KIND: &str = "dns.check";

/// What the job carries.
///
/// Identifiers only: the record set, the selectors and the cadence are all read
/// fresh, because a payload written ten minutes ago describes a domain that may
/// since have been edited.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payload {
    /// The domain to verify.
    pub domain_id: DomainId,
    /// Whether to run the DNSBL sweep and the live authentication self-test.
    #[serde(default)]
    pub deep: bool,
    /// What caused this sweep, recorded on the run row.
    #[serde(default = "default_trigger")]
    pub trigger: String,
}

/// The trigger recorded when the payload does not name one.
fn default_trigger() -> String {
    "scheduled".to_owned()
}

/// Verify one domain's DNS.
#[derive(Debug, Default, Clone, Copy)]
pub struct DnsCheckHandler;

#[async_trait]
impl JobHandler for DnsCheckHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let payload: Payload = serde_json::from_value(job.payload.clone()).map_err(|error| {
            JobError::permanent("bad_payload", format!("dns.check payload: {error}"))
        })?;
        let workspace: WorkspaceId = job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "dns.check acts for one workspace")
        })?;

        // Offline mode is an auditable refusal, not a silent no-op: a sweep that
        // could not run must never leave a domain looking verified.
        if ctx.config().egress.offline_mode {
            return Err(JobError::permanent(
                "offline_mode",
                "TP_OFFLINE_MODE is on; DNS verification is disabled on this instance.",
            ));
        }

        let checker = domain::dns_checker(ctx.config())
            .map_err(|error| JobError::retryable("resolver_unavailable", error.to_string()))?;

        let scope = WorkspaceScope::system_for(workspace);
        DomainService::new(ctx.clone())
            .verify(
                &scope,
                workspace,
                payload.domain_id,
                &checker,
                &payload.trigger,
                payload.deep,
            )
            .await
            .map_err(|error| {
                // A domain deleted between enqueue and run is not worth
                // retrying; anything else might be.
                if error.to_string().contains("no such domain") {
                    JobError::permanent("domain_gone", error.to_string())
                } else {
                    JobError::retryable("dns_check_failed", error.to_string())
                }
            })?;
        Ok(())
    }

    /// Three resolvers × a dozen names, plus an MTA-STS policy fetch. Two
    /// minutes is generous; longer means a resolver is hanging and the lease
    /// should come back.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(2))
    }

    /// Public resolvers rate-limit. A per-process ceiling keeps a 200-domain
    /// bulk import from entering the fast cadence all at once and manufacturing
    /// the exact "propagating, 2 of 3" ambiguity the feature exists to remove.
    fn max_concurrency(&self) -> u32 {
        4
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(DnsCheckHandler)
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
    fn the_payload_round_trips_and_defaults_its_trigger() {
        let payload = Payload {
            domain_id: DomainId::new(),
            deep: false,
            trigger: default_trigger(),
        };
        let json = serde_json::to_value(&payload).unwrap();
        let back: Payload = serde_json::from_value(json).unwrap();
        assert_eq!(back, payload);

        let minimal: Payload =
            serde_json::from_value(serde_json::json!({ "domain_id": DomainId::new() })).unwrap();
        assert_eq!(minimal.trigger, "scheduled");
        assert!(!minimal.deep);
    }

    #[test]
    fn the_kind_is_stable_because_queued_rows_outlive_a_deploy() {
        assert_eq!(DnsCheckHandler.kind(), "dns.check");
    }

    #[test]
    fn the_runtime_ceiling_is_long_enough_for_three_resolvers_and_no_longer() {
        let runtime = DnsCheckHandler.max_runtime().expect("a ceiling is set");
        assert!(runtime >= Duration::from_mins(1));
        assert!(runtime <= Duration::from_mins(5));
    }

    #[test]
    fn concurrency_is_capped_so_a_bulk_import_does_not_trip_public_resolvers() {
        assert!(DnsCheckHandler.max_concurrency() <= 8);
    }
}
