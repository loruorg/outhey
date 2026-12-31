//! Shutdown signalling.
//!
//! A second signal during the drain aborts immediately. An operator pressing
//! Ctrl-C twice means it, and a process that ignores the second one is a
//! process people learn to `kill -9` — which is exactly what the drain exists
//! to avoid.

use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// Exit code for "interrupted", by convention 128 + SIGINT.
pub(crate) const EXIT_INTERRUPTED: i32 = 130;

/// Exit code for a drain that did not finish inside the grace period.
///
/// `EX_TEMPFAIL` from `sysexits.h`: the work did not fail, it did not finish.
pub(crate) const EXIT_DRAIN_TIMEOUT: i32 = 75;

/// Wait for SIGTERM, SIGINT or SIGQUIT, then cancel the token.
///
/// Returns when the first signal has been handled. The caller then drains; a
/// second signal is handled by [`abort_on_second_signal`], which runs
/// concurrently.
pub(crate) async fn wait_for_shutdown(token: &CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        // A failure to install a handler is not fatal: the process still runs,
        // it just cannot drain gracefully on that signal. Say so and carry on
        // rather than refusing to start.
        let mut term = match signal(SignalKind::terminate()) {
            Ok(stream) => Some(stream),
            Err(error) => {
                tracing::warn!(%error, "cannot handle SIGTERM; shutdown will not be graceful");
                None
            }
        };
        let mut interrupt = match signal(SignalKind::interrupt()) {
            Ok(stream) => Some(stream),
            Err(error) => {
                tracing::warn!(%error, "cannot handle SIGINT");
                None
            }
        };

        match (term.as_mut(), interrupt.as_mut()) {
            (Some(term), Some(interrupt)) => {
                tokio::select! {
                    _ = term.recv() => tracing::info!("SIGTERM received"),
                    _ = interrupt.recv() => tracing::info!("SIGINT received"),
                    () = token.cancelled() => {}
                }
            }
            (Some(term), None) => {
                tokio::select! {
                    _ = term.recv() => tracing::info!("SIGTERM received"),
                    () = token.cancelled() => {}
                }
            }
            (None, Some(interrupt)) => {
                tokio::select! {
                    _ = interrupt.recv() => tracing::info!("SIGINT received"),
                    () = token.cancelled() => {}
                }
            }
            (None, None) => token.cancelled().await,
        }
    }

    #[cfg(not(unix))]
    {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "cannot handle Ctrl-C");
                }
            }
            () = token.cancelled() => {}
        }
    }

    token.cancel();
}

/// Watch for a second signal while the drain runs.
///
/// Resolves only when one arrives; the caller races it against the drain.
pub(crate) async fn second_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let term = signal(SignalKind::terminate());
        let interrupt = signal(SignalKind::interrupt());
        match (term, interrupt) {
            (Ok(mut term), Ok(mut interrupt)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = interrupt.recv() => {}
                }
            }
            _ => std::future::pending().await,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// How long to let in-flight work finish, clamped to something sane.
///
/// An operator who sets `TP_SHUTDOWN_TIMEOUT=0` means "do not wait", and one who
/// sets `24h` has almost certainly typed the wrong unit — the orchestrator will
/// `SIGKILL` long before that, so the promise would be a lie.
#[must_use]
pub(crate) fn clamp_grace(configured: Duration) -> Duration {
    configured.min(Duration::from_mins(10))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grace_period_is_clamped_to_something_an_orchestrator_will_honour() {
        assert_eq!(
            clamp_grace(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(clamp_grace(Duration::ZERO), Duration::ZERO);
        assert_eq!(
            clamp_grace(Duration::from_hours(24)),
            Duration::from_mins(10),
            "a 24-hour grace period is a promise no orchestrator will keep"
        );
    }

    #[test]
    fn the_exit_codes_are_the_conventional_ones() {
        assert_eq!(EXIT_INTERRUPTED, 130, "128 + SIGINT");
        assert_eq!(EXIT_DRAIN_TIMEOUT, 75, "EX_TEMPFAIL");
    }

    #[tokio::test]
    async fn an_already_cancelled_token_returns_immediately() {
        let token = CancellationToken::new();
        token.cancel();
        // Would hang if the cancellation branch were missing from the select.
        tokio::time::timeout(Duration::from_secs(2), wait_for_shutdown(&token))
            .await
            .expect("must not wait for a signal that will never come");
    }
}
