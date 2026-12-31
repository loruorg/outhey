//! Job handlers — one module per job kind.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Each submodule is owned by the
//! package that owns its job kind.
//!
//! [`registry`] is the seam: a package writes its handler in its own module,
//! registers it at startup, and nothing central has to learn about it.

pub mod registry;

// ── Stubs owned by later packages ───────────────────────────────────────────
pub mod ai_generate;
// The protection/alert evaluator and the worker pool were both written in full
// and never declared, so neither was reachable from the binary: no auto-pause,
// and no job ever claimed.
pub mod alert_evaluate;
pub mod analytics_rollup;
pub mod automation_run;
// Abuse feedback (RFC 5965). A sibling of `reply_ingest` rather than part of
// it: an ARF report arrives down the same IMAP pipe as a reply but must
// suppress the reporting address whether or not threading or classification is
// working. Declared plainly here for the same reason `alert_evaluate` is — a
// module the binary cannot see is a module that never runs.
pub mod complaint_ingest;
pub mod dns_check;
pub mod domain_verify;
pub mod export;
pub mod gdpr_erase;
pub mod handler;
pub mod lead_enrich;
pub mod lead_import;
pub mod lead_verify;
pub mod mailbox_connect;
pub mod mailbox_probe;
// The job that fetches mail. `services::imap` has always enqueued
// `mailbox.sync` and nothing claimed it, so every inbound path downstream —
// the unified inbox, the DSN gate, ARF reports, reply classification — was
// unreachable. Declared plainly here for the same reason as its neighbours: a
// module the binary cannot see is a module that never runs.
pub mod mailbox_sync;
pub mod notification_digest;
pub mod placement_test;
pub mod reply_ingest;
pub mod report_ingest;
pub mod report_schedule;
pub mod retention;
pub mod send_email;
// WP-11: the metering roll-up, the credit sweeper, the Stripe meter shipper and
// the nightly reconcile. Declared plainly, because a module attached with
// `#[path]` from elsewhere is a subsystem the binary cannot see.
pub mod usage_rollup;
pub mod warmup_send;
pub mod webhook_deliver;
pub mod worker;

pub use registry::{JobEnvelope, JobError, JobHandler, JobRegistry};
