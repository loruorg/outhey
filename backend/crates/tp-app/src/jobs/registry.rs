//! The job-handler registry — the seam WP-03 and every later package attach to.
//!
//! WP-01 owns the *shape*: what a handler is, how one is registered, and how
//! the worker loop finds the handler for a claimed row. WP-03 owns the queue
//! itself — the claim query, leases, backoff, dead-lettering — and the packages
//! after it own the handlers.
//!
//! The registry exists so that adding a job kind never means editing a file
//! somebody else owns. A package writes its handler in its own module and
//! registers it at startup; nothing central has to learn about it.

// ── Module attachment (WP-03) ───────────────────────────────────────────────
//
// `jobs/mod.rs` is owned by WP-01 and lists the modules that existed when it was
// written. WP-03 owns `jobs/handler.rs` and `jobs/worker.rs` but **not**
// `jobs/mod.rs`, and two packages editing one registration file is exactly the
// conflict SPEC.md §5.0 rule 2 exists to prevent. So they are attached here,
// from a file this package does own. `#[path]` on a module declared inside
// `registry.rs` resolves relative to `jobs/`, so these are the real
// `jobs/handler.rs` and `jobs/worker.rs`.
//
// Both now live in `jobs/mod.rs` as plain `pub mod handler;` / `pub mod worker;`,
// which is the arrangement the note here used to offer. The re-exports below
// keep the short names working.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tp_domain::ids::{JobId, WorkspaceId};

pub use super::handler::{LeaseExpiry, Outcome};
pub use super::worker::WorkerPool;
pub use tp_db::queue::RetryPolicy;

/// One claimed job, as a handler sees it.
///
/// The minimum a handler needs to do its work and to be idempotent. WP-03 adds
/// the queue-side columns — lease, fencing token, scheduled time — to its own
/// row type; a handler must not need them, because a handler that reasons about
/// its own lease is a handler that will eventually get the reasoning wrong.
#[derive(Debug, Clone)]
pub struct JobEnvelope {
    /// The queue row.
    pub id: JobId,
    /// The kind, matching [`JobHandler::kind`].
    pub kind: String,
    /// The workspace this job acts for. `None` for instance-wide work.
    pub workspace_id: Option<WorkspaceId>,
    /// The handler's own arguments.
    pub payload: serde_json::Value,
    /// 1 on the first run. A handler may use it to decide whether to log
    /// loudly, never to decide whether to be careful.
    pub attempt: u32,
}

/// Why a job failed, and whether trying again could help.
///
/// The distinction is the whole point. Retrying a permanent failure burns
/// attempts and, on a send path, risks a duplicate email to a prospect. So the
/// decision is made by the handler — which knows *why* — and not by the queue,
/// which only knows that something returned an error.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// Try again after the backoff.
    #[error("{message}")]
    Retryable {
        /// A stable `snake_case` code, stored in `job.last_error->>'code'` so
        /// "show me every mailbox failing with 5.7.26 this week" is a query
        /// rather than a grep (design-backend.md §13.4).
        code: &'static str,
        /// Human-readable detail.
        message: String,
    },
    /// Do not try again. Dead-letter it.
    #[error("{message}")]
    Permanent {
        /// A stable `snake_case` code.
        code: &'static str,
        /// Human-readable detail.
        message: String,
    },
}

impl JobError {
    /// A failure worth retrying.
    #[must_use]
    pub fn retryable(code: &'static str, message: impl Into<String>) -> Self {
        Self::Retryable {
            code,
            message: message.into(),
        }
    }

    /// A failure that will fail identically forever.
    #[must_use]
    pub fn permanent(code: &'static str, message: impl Into<String>) -> Self {
        Self::Permanent {
            code,
            message: message.into(),
        }
    }

    /// Should the queue schedule another attempt?
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Retryable { .. })
    }

    /// The stable code recorded on the job row.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Retryable { code, .. } | Self::Permanent { code, .. } => code,
        }
    }
}

/// What a handler must satisfy.
///
/// **Handlers must be idempotent.** At-least-once delivery is what a queue can
/// promise; a worker can die between doing the work and marking the row done,
/// and the reaper will hand the same job to somebody else. For sends, the
/// structural guarantee is the compare-and-swap on `scheduled_send`
/// (design-backend.md §9), not this trait — but every handler still has to
/// tolerate being run twice.
#[async_trait]
pub trait JobHandler: Send + Sync + fmt::Debug + 'static {
    /// The `job.kind` value this handler claims. Must be unique across the
    /// registry; [`JobRegistry::register`] refuses a duplicate.
    fn kind(&self) -> &'static str;

    /// Do the work.
    ///
    /// The simple contract: `Ok(())` means [`Outcome::Done`]. A handler that
    /// needs the richer vocabulary — "already done", "come back in an hour",
    /// "never try this again" — overrides [`JobHandler::execute`] instead and
    /// leaves this unimplemented by delegating to it.
    async fn run(&self, ctx: &crate::AppCtx, job: &JobEnvelope) -> Result<(), JobError>;

    /// Do the work, with the full outcome vocabulary of design-backend.md §8.5.
    ///
    /// This is what the worker actually calls. The default adapts [`Self::run`],
    /// so a handler that only ever succeeds or fails writes one method and a
    /// handler that needs `NoOp`/`Snooze`/`Abandon` overrides this one.
    ///
    /// `Snooze` is the important one: it reschedules **without consuming an
    /// attempt**, which is how a provider's "not now" (`421 4.7.28`,
    /// `450 4.2.1`, greylisting `451 4.7.1`) becomes a wait rather than a
    /// spent retry budget.
    async fn execute(&self, ctx: &crate::AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        self.run(ctx, job).await.map(|()| Outcome::Done)
    }

    /// How long one attempt may take before the lease is considered lost.
    ///
    /// `None` uses `TP_JOB_LEASE_DURATION`. A handler that legitimately takes
    /// longer — a 100k-row import — overrides it rather than having its work
    /// reclaimed underneath it.
    fn max_runtime(&self) -> Option<Duration> {
        None
    }

    /// What the reaper does when this kind's lease expires while it is running.
    ///
    /// **Every kind that can put a message on the wire must return
    /// [`LeaseExpiry::Quarantine`].** The default is `Requeue` because most work
    /// is idempotent and recoverable; the exception is the one that matters, and
    /// it is stated per handler rather than inferred from the kind's name.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }

    /// How many attempts before dead-lettering, and how the waits grow.
    ///
    /// Defaults to the per-kind curve in design-backend.md §8.8.
    fn retry_policy(&self) -> RetryPolicy {
        RetryPolicy::for_kind(self.kind())
    }

    /// How many jobs of this kind may run at once **in this process**.
    ///
    /// Separate from the global worker concurrency: an import that streams a
    /// 100 MB CSV wants a ceiling of one or two even on a box that happily runs
    /// fifty sends. `u32::MAX` means "only the global limit applies".
    fn max_concurrency(&self) -> u32 {
        u32::MAX
    }
}

/// Every registered handler, keyed by kind.
///
/// Immutable once built, so it can live in [`crate::AppCtx`] behind an `Arc`
/// with no lock on the hot path — the worker loop looks a handler up on every
/// claimed job.
#[derive(Debug, Clone, Default)]
pub struct JobRegistry {
    handlers: BTreeMap<&'static str, Arc<dyn JobHandler>>,
}

/// Registering two handlers for one kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "two handlers are registered for job kind `{kind}`. Each kind has exactly one \
     handler; if two packages need to react to the same event, that is what the \
     event bus is for."
)]
pub struct DuplicateKind {
    /// The kind that was registered twice.
    pub kind: &'static str,
}

impl JobRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a handler.
    ///
    /// Fails on a duplicate kind rather than silently replacing: a silent
    /// replacement means one package's jobs stop running and nothing says so.
    pub fn register(&mut self, handler: Arc<dyn JobHandler>) -> Result<(), DuplicateKind> {
        let kind = handler.kind();
        if self.handlers.contains_key(kind) {
            return Err(DuplicateKind { kind });
        }
        self.handlers.insert(kind, handler);
        Ok(())
    }

    /// Builder form, for a startup chain.
    pub fn with(mut self, handler: Arc<dyn JobHandler>) -> Result<Self, DuplicateKind> {
        self.register(handler)?;
        Ok(self)
    }

    /// The handler for a claimed row's kind.
    ///
    /// `None` means the queue holds a kind this binary does not implement — a
    /// downgrade, or a job enqueued by a newer version. The worker loop must
    /// treat that as a permanent failure with a named code, never as a
    /// success, or the job disappears silently.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<&Arc<dyn JobHandler>> {
        self.handlers.get(kind)
    }

    /// Every registered kind, sorted. Printed at boot and returned by
    /// `/api/v1/system/info`, so an operator can see what this build can run.
    #[must_use]
    pub fn kinds(&self) -> Vec<&'static str> {
        self.handlers.keys().copied().collect()
    }

    /// How many handlers are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    /// No handlers registered.
    ///
    /// True for a WP-01-only build: the supervisor loop starts, claims nothing,
    /// and says so at boot rather than looking like a broken worker.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }

    /// Every registered kind, as owned strings, for binding into the claim's
    /// `text[]` parameter.
    ///
    /// An **empty** registry must never be passed to the claim as "all kinds":
    /// `cardinality($3) = 0` means "everything", so a build with no handlers
    /// would claim every job in the queue and dead-letter it as `unknown_kind`.
    /// [`Self::claimable_kinds`] returns `None` for that case so the worker can
    /// refuse to claim at all.
    #[must_use]
    pub fn claimable_kinds(&self) -> Option<Vec<String>> {
        if self.handlers.is_empty() {
            None
        } else {
            Some(
                self.handlers
                    .keys()
                    .map(|kind| (*kind).to_owned())
                    .collect(),
            )
        }
    }

    /// The kinds whose lease expiry is safe to requeue automatically.
    ///
    /// This is what the reaper binds. It must come from the live registry: a
    /// hardcoded list would keep requeuing a kind long after somebody changed
    /// its policy to `Quarantine`, and the symptom would be a duplicate email.
    #[must_use]
    pub fn requeue_kinds(&self) -> Vec<String> {
        self.handlers
            .iter()
            .filter(|(_, handler)| handler.on_lease_expiry().is_automatic())
            .map(|(kind, _)| (*kind).to_owned())
            .collect()
    }

    /// The kinds that must be quarantined on lease expiry.
    #[must_use]
    pub fn quarantine_kinds(&self) -> Vec<String> {
        self.handlers
            .iter()
            .filter(|(_, handler)| !handler.on_lease_expiry().is_automatic())
            .map(|(kind, _)| (*kind).to_owned())
            .collect()
    }

    /// The lease to grant a kind, given the instance default.
    #[must_use]
    pub fn lease_for(&self, kind: &str, default: Duration) -> Duration {
        self.handlers
            .get(kind)
            .and_then(|handler| handler.max_runtime())
            .unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Noop(&'static str);

    #[async_trait]
    impl JobHandler for Noop {
        fn kind(&self) -> &'static str {
            self.0
        }
        async fn run(&self, _ctx: &crate::AppCtx, _job: &JobEnvelope) -> Result<(), JobError> {
            Ok(())
        }
    }

    #[test]
    fn an_empty_registry_says_so() {
        let registry = JobRegistry::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert!(registry.kinds().is_empty());
        assert!(registry.get("send_email").is_none());
    }

    #[test]
    fn handlers_are_found_by_kind() {
        let registry = JobRegistry::new()
            .with(Arc::new(Noop("send_email")))
            .expect("first registration")
            .with(Arc::new(Noop("lead_import")))
            .expect("second registration");

        assert_eq!(registry.len(), 2);
        assert_eq!(registry.kinds(), vec!["lead_import", "send_email"]);
        assert!(registry.get("send_email").is_some());
        assert!(registry.get("nothing_like_this").is_none());
    }

    #[test]
    fn a_duplicate_kind_is_refused_rather_than_silently_replacing() {
        let mut registry = JobRegistry::new();
        registry
            .register(Arc::new(Noop("send_email")))
            .expect("first registration");
        let error = registry
            .register(Arc::new(Noop("send_email")))
            .expect_err("the second must be refused");
        assert_eq!(error.kind, "send_email");
        assert!(error.to_string().contains("exactly one handler"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn retryable_and_permanent_are_distinguishable_and_carry_a_stable_code() {
        let retry = JobError::retryable("smtp_deferred", "451 4.7.1 try again later");
        assert!(retry.is_retryable());
        assert_eq!(retry.code(), "smtp_deferred");

        let permanent = JobError::permanent("smtp_rejected", "550 5.1.1 no such user");
        assert!(!permanent.is_retryable());
        assert_eq!(permanent.code(), "smtp_rejected");
        assert_eq!(permanent.to_string(), "550 5.1.1 no such user");
    }

    #[test]
    fn a_handler_may_extend_its_own_runtime() {
        #[derive(Debug)]
        struct SlowImport;

        #[async_trait]
        impl JobHandler for SlowImport {
            fn kind(&self) -> &'static str {
                "lead_import"
            }
            async fn run(&self, _ctx: &crate::AppCtx, _job: &JobEnvelope) -> Result<(), JobError> {
                Ok(())
            }
            fn max_runtime(&self) -> Option<std::time::Duration> {
                Some(std::time::Duration::from_mins(30))
            }
        }

        assert_eq!(Noop("x").max_runtime(), None);
        assert_eq!(
            SlowImport.max_runtime(),
            Some(std::time::Duration::from_mins(30))
        );
    }

    /// A handler that can put a message on the wire.
    #[derive(Debug)]
    struct Sender;

    #[async_trait]
    impl JobHandler for Sender {
        fn kind(&self) -> &'static str {
            "send.email"
        }
        async fn run(&self, _ctx: &crate::AppCtx, _job: &JobEnvelope) -> Result<(), JobError> {
            Ok(())
        }
        fn on_lease_expiry(&self) -> LeaseExpiry {
            LeaseExpiry::Quarantine
        }
    }

    #[test]
    fn the_reaper_gets_its_requeue_list_from_the_live_registry() {
        let registry = JobRegistry::new()
            .with(Arc::new(Sender))
            .expect("send handler")
            .with(Arc::new(Noop("dns.check")))
            .expect("dns handler");

        assert_eq!(registry.requeue_kinds(), vec!["dns.check"]);
        assert_eq!(
            registry.quarantine_kinds(),
            vec!["send.email"],
            "a kind that can send must never be requeued automatically"
        );
    }

    #[test]
    fn an_empty_registry_refuses_to_claim_rather_than_claiming_everything() {
        // `cardinality($3) = 0` means "all kinds" in the claim query. A build
        // with no handlers passing an empty list would claim the whole queue and
        // dead-letter it as unknown_kind.
        assert_eq!(JobRegistry::new().claimable_kinds(), None);
        let registry = JobRegistry::new()
            .with(Arc::new(Noop("dns.check")))
            .expect("one handler");
        assert_eq!(
            registry.claimable_kinds(),
            Some(vec!["dns.check".to_owned()])
        );
    }

    #[test]
    fn a_lease_falls_back_to_the_instance_default_and_is_overridable() {
        let default = std::time::Duration::from_mins(2);
        let registry = JobRegistry::new()
            .with(Arc::new(Noop("dns.check")))
            .expect("one handler");
        assert_eq!(registry.lease_for("dns.check", default), default);
        assert_eq!(
            registry.lease_for("nothing.registered", default),
            default,
            "an unknown kind must not panic; the worker dead-letters it by name"
        );
    }

    #[tokio::test]
    async fn the_default_execute_reports_a_plain_success_as_done() {
        let ctx = crate::AppCtx::build(crate::CtxParts::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                .expect("a lazy pool needs no server"),
            crate::AppConfig::for_tests(),
            tokio_util::sync::CancellationToken::new(),
        ));
        let job = JobEnvelope {
            id: JobId::new(),
            kind: "dns.check".to_owned(),
            workspace_id: None,
            payload: serde_json::Value::Null,
            attempt: 1,
        };
        let outcome = Noop("dns.check")
            .execute(&ctx, &job)
            .await
            .expect("the handler succeeds");
        assert_eq!(outcome, Outcome::Done);
    }
}
