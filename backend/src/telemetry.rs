//! Tracing and metrics initialisation.
//!
//! Two properties matter here and both are about the self-hoster:
//!
//! - **Nothing leaves the machine by default.** No OTLP endpoint, no Sentry
//!   DSN, no metrics scrape target. The operator turns each on explicitly.
//! - **The recorder is always installed**, even when `/metrics` is not served.
//!   `metrics::counter!` calls all over the codebase must not be conditional on
//!   configuration, or a counter reads zero for a reason nobody can find.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tp_app::config::{AppConfig, LogFormat};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// Renders the Prometheus exposition from the installed recorder.
#[derive(Clone)]
pub(crate) struct PrometheusRenderer(PrometheusHandle);

impl std::fmt::Debug for PrometheusRenderer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrometheusRenderer")
    }
}

impl tp_api::MetricsRenderer for PrometheusRenderer {
    fn render(&self) -> String {
        self.0.render()
    }
}

/// Install the tracing subscriber.
///
/// Called once, before the tokio runtime exists, so a configuration error is a
/// plain message rather than a panic inside a worker thread.
pub(crate) fn init_tracing(config: &AppConfig) -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_new(&config.observability.log_level)
        .with_context(|| {
            format!(
                "TP_LOG_LEVEL is `{}`, which is not a valid tracing filter.\n  \
                 Examples: `info`, `debug`, `info,sqlx=warn`, `info,outhey::sending=debug`",
                config.observability.log_level
            )
        })?;

    let registry = tracing_subscriber::registry().with(filter);
    match config.observability.log_format {
        LogFormat::Json => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_current_span(true),
            )
            .try_init(),
        LogFormat::Compact => registry
            .with(tracing_subscriber::fmt::layer().compact())
            .try_init(),
        LogFormat::Pretty => registry
            .with(tracing_subscriber::fmt::layer().pretty())
            .try_init(),
    }
    // A second init means this was called twice — worth reporting, not worth
    // aborting a boot over.
    .map_err(|error| anyhow::anyhow!("a tracing subscriber was already installed: {error}"))
}

/// Install the metrics recorder.
///
/// Always, regardless of `TP_METRICS_ENABLED`: that setting controls whether
/// the exposition is *served*, not whether counters are *recorded*. Recording
/// costs an atomic increment; not recording costs an operator an afternoon
/// wondering why a counter is zero.
pub(crate) fn init_metrics() -> Result<Arc<dyn tp_api::MetricsRenderer>> {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .context("installing the Prometheus recorder")?;
    Ok(Arc::new(PrometheusRenderer(handle)))
}

/// Describe the metrics whose names are a stable API.
///
/// Registering them up front means a scrape before the first event still shows
/// the series, with a zero, rather than omitting it — an absent series and a
/// zero series mean very different things on a dashboard.
pub(crate) fn describe_metrics() {
    metrics::describe_counter!(
        "outhey_http_error_total",
        "HTTP responses that carried a problem document, by code and status"
    );
    metrics::describe_counter!(
        "outhey_http_panic_total",
        "Handler panics caught at the HTTP edge"
    );
    metrics::describe_counter!(
        "outhey_db_tx_retry_total",
        "Transactions retried after a serialization failure or deadlock"
    );
    // The instance audit chain is one row and every login queues on it
    // (`tp_db::repo::audit::append`). Both series exist from boot for the reason
    // in this function's doc comment, and the second one is the one to alert on:
    // `> 0` means an operation was refused because its audit entry could not be
    // sealed, which is the deliberate fail-closed path and never routine.
    metrics::describe_counter!(
        "outhey_audit_chain_wait_retry_total",
        "Extra turns taken in the queue for the audit chain head before an entry was sealed"
    );
    metrics::describe_counter!(
        "outhey_audit_chain_wait_exhausted_total",
        "Audit appends that ran out of turns for the chain head. Each one refused the operation \
         it was recording rather than performing it unlogged"
    );
    metrics::describe_gauge!(
        "outhey_worker_heartbeat_age_seconds",
        "Seconds since the worker pool last reported"
    );
    metrics::describe_gauge!(
        "outhey_build_info",
        "Always 1; the labels carry the version and commit"
    );
    // Published at every boot of a billing-enabled instance, zero included, so
    // an alert can be written as `> 0` rather than having to distinguish
    // "no mismatches" from "the series does not exist yet".
    metrics::describe_gauge!(
        "outhey_billing_price_mismatches",
        "Plan prices where the shipped catalogue, `plan_price` and Stripe disagree about what a \
         customer is charged. Non-zero means a wrong amount can be debited"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_log_filter_is_reported_with_examples() {
        let mut config = AppConfig::for_tests();
        config.observability.log_level = "info,sqlx=not_a_level".to_owned();
        let error = init_tracing(&config).expect_err("must refuse");
        let text = format!("{error:#}");
        assert!(text.contains("TP_LOG_LEVEL"));
        assert!(text.contains("info,sqlx=warn"));
    }

    #[test]
    fn describing_metrics_is_safe_without_a_recorder() {
        // Called from `main` before the recorder exists in some paths; the
        // metrics facade no-ops rather than panicking, and this pins that.
        describe_metrics();
    }
}
