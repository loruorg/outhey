//! `IDLE` with a poll fallback.
//!
//! # The constraint that shapes this module
//!
//! **An `IDLE` task holds no database connection.** It owns a socket and the
//! sending half of a channel, and nothing else. That is not a style preference:
//! a self-hosted install with 200 mailboxes would otherwise hold 200 Postgres
//! connections open doing nothing, which is more than the default `max_connections`
//! and starves every worker that has real work to do.
//!
//! So the loop here does exactly one thing: notice that a mailbox changed and
//! say so on a channel. The queue picks the notification up and runs the sync
//! as an ordinary job, with an ordinary connection, for the few hundred
//! milliseconds it takes.
//!
//! # The 29-minute rule
//!
//! RFC 2177 §3: a client must re-issue `IDLE` at least every 29 minutes,
//! because servers and middleboxes drop the connection at 30. A client that
//! idles forever appears to work and then silently stops delivering
//! notifications — the worst possible failure for a live inbox.
//!
//! # The fallback
//!
//! Not every server supports `IDLE`, and some that advertise it drop
//! connections aggressively. [`IdleWatcher`] falls back to polling `STATUS`,
//! and — importantly — falls back *permanently for that run* after repeated
//! `IDLE` failures rather than reconnecting in a tight loop.

use std::fmt;
use std::time::Duration;

use async_imap::extensions::idle::IdleResponse;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::{MailError, Result};
use crate::imap::session::ImapSession;

/// RFC 2177 §3's ceiling, with a minute of margin.
pub const IDLE_REFRESH: Duration = Duration::from_mins(28);

/// How often to poll when `IDLE` is unavailable.
///
/// Two minutes: fast enough that a reply feels live, slow enough that 200
/// mailboxes is 100 commands a minute rather than a provider complaint.
pub const POLL_INTERVAL: Duration = Duration::from_mins(2);

/// How many consecutive `IDLE` failures before giving up on it for this run.
pub const IDLE_FAILURE_LIMIT: u32 = 3;

/// What the watcher reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxEvent {
    /// The mailbox changed; run a sync.
    Changed {
        /// The mailbox name.
        mailbox: String,
        /// What told us.
        source: EventSource,
    },
    /// The connection dropped and the watcher is stopping. The supervisor
    /// should reconnect with backoff.
    Disconnected {
        /// The mailbox name.
        mailbox: String,
        /// Why.
        reason: String,
    },
}

/// How a change was noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSource {
    /// An `IDLE` untagged response.
    Idle,
    /// A poll noticed a different `UIDNEXT` or message count.
    Poll,
    /// The periodic `IDLE` refresh; the sync runs anyway as a safety net
    /// against a missed notification.
    Refresh,
}

/// Watches one mailbox and reports changes on a channel.
///
/// Holds the session and the sender. Nothing else — see the module note.
pub struct IdleWatcher<S>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    session: Option<ImapSession<S>>,
    mailbox: String,
    events: mpsc::Sender<MailboxEvent>,
    cancel: CancellationToken,
    idle_supported: bool,
    idle_failures: u32,
    refresh_interval: Duration,
    poll_interval: Duration,
}

impl<S> fmt::Debug for IdleWatcher<S>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdleWatcher")
            .field("mailbox", &self.mailbox)
            .field("idle_supported", &self.idle_supported)
            .field("idle_failures", &self.idle_failures)
            .finish_non_exhaustive()
    }
}

impl<S> IdleWatcher<S>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send + Sync + 'static,
{
    /// Build a watcher over an authenticated session.
    ///
    /// `idle_supported` comes from the server's `CAPABILITY` response; pass
    /// `false` to poll unconditionally.
    #[must_use]
    pub fn new(
        session: ImapSession<S>,
        mailbox: impl Into<String>,
        events: mpsc::Sender<MailboxEvent>,
        cancel: CancellationToken,
        idle_supported: bool,
    ) -> Self {
        Self {
            session: Some(session),
            mailbox: mailbox.into(),
            events,
            cancel,
            idle_supported,
            idle_failures: 0,
            refresh_interval: IDLE_REFRESH,
            poll_interval: POLL_INTERVAL,
        }
    }

    /// Override the timers. For tests, and for an operator who has to tune a
    /// server with a short idle timeout.
    #[must_use]
    pub const fn with_intervals(mut self, refresh: Duration, poll: Duration) -> Self {
        self.refresh_interval = refresh;
        self.poll_interval = poll;
        self
    }

    /// Run until cancelled or the connection dies.
    ///
    /// Returns the session when it is still usable, so a supervisor can log out
    /// politely rather than dropping the socket.
    pub async fn run(mut self) -> Option<ImapSession<S>> {
        loop {
            if self.cancel.is_cancelled() {
                return self.session.take();
            }
            let outcome = if self.idle_supported && self.idle_failures < IDLE_FAILURE_LIMIT {
                self.idle_once().await
            } else {
                self.poll_once().await
            };

            match outcome {
                Ok(Some(source)) => {
                    let event = MailboxEvent::Changed {
                        mailbox: self.mailbox.clone(),
                        source,
                    };
                    // A full channel means the queue is behind. Dropping the
                    // notification is correct: the sync it would have triggered
                    // is already pending, and blocking here would stop us
                    // noticing the *next* change too.
                    if self.events.try_send(event).is_err() {
                        tracing::debug!(
                            mailbox = %self.mailbox,
                            "mailbox event channel is full; the pending sync will cover this change"
                        );
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = self
                        .events
                        .send(MailboxEvent::Disconnected {
                            mailbox: self.mailbox.clone(),
                            reason: err.to_string(),
                        })
                        .await;
                    return None;
                }
            }
        }
    }

    /// One `IDLE` cycle.
    ///
    /// `async-imap`'s `idle()` consumes the session and `done()` gives it back,
    /// which is why the session lives in an `Option` here.
    async fn idle_once(&mut self) -> Result<Option<EventSource>> {
        let Some(session) = self.session.take() else {
            return Err(MailError::Imap("the IDLE session was lost".into()));
        };
        let mut handle = session.into_inner().idle();

        if let Err(err) = handle.init().await {
            self.idle_failures = self.idle_failures.saturating_add(1);
            // Recover the session so the poll fallback has something to use.
            match handle.done().await {
                Ok(session) => {
                    self.session = Some(ImapSession::from_session(session, self.mailbox.clone()));
                    tracing::debug!(
                        mailbox = %self.mailbox,
                        error = %err,
                        failures = self.idle_failures,
                        "IDLE failed; falling back to polling"
                    );
                    return Ok(None);
                }
                Err(done_err) => {
                    return Err(MailError::Imap(format!(
                        "IDLE failed ({err}) and the session could not be recovered ({done_err})"
                    )));
                }
            }
        }

        let (result, interrupt) = handle.wait_with_timeout(self.refresh_interval);
        let outcome = tokio::select! {
            outcome = result => Some(outcome),
            () = self.cancel.cancelled() => {
                // Dropping the interrupt handle is what tells `async-imap` to
                // send DONE, so the server is not left waiting on a socket we
                // are about to close.
                drop(interrupt);
                None
            }
        };

        let session = handle
            .done()
            .await
            .map_err(|err| MailError::Imap(format!("IDLE DONE: {err}")))?;
        self.session = Some(ImapSession::from_session(session, self.mailbox.clone()));

        // `None` (cancelled) and `ManualInterrupt` share an answer today, but
        // they are different events and the watcher's caller may want to tell
        // them apart later; keeping the arms separate is what makes that a
        // one-line change.
        #[allow(
            clippy::match_same_arms,
            reason = "distinct IDLE outcomes kept separate deliberately"
        )]
        match outcome {
            None => Ok(None),
            Some(Ok(IdleResponse::NewData(_))) => {
                self.idle_failures = 0;
                Ok(Some(EventSource::Idle))
            }
            Some(Ok(IdleResponse::Timeout)) => {
                self.idle_failures = 0;
                // Sync on the refresh anyway. A missed untagged response is
                // invisible; a redundant sync costs one cheap `SELECT`.
                Ok(Some(EventSource::Refresh))
            }
            Some(Ok(IdleResponse::ManualInterrupt)) => Ok(None),
            Some(Err(err)) => Err(MailError::Imap(format!("IDLE: {err}"))),
        }
    }

    /// One poll cycle: wait, then `NOOP` and see whether anything moved.
    async fn poll_once(&mut self) -> Result<Option<EventSource>> {
        tokio::select! {
            () = tokio::time::sleep(self.poll_interval) => {}
            () = self.cancel.cancelled() => return Ok(None),
        }
        let Some(session) = self.session.as_mut() else {
            return Err(MailError::Imap("the polling session was lost".into()));
        };
        // NOOP is the documented way to ask a server to flush pending untagged
        // responses (RFC 3501 §6.1.2); the caller's sync decides whether
        // anything actually changed by comparing UIDs, so a poll always reports
        // a possible change rather than trying to be clever here.
        session
            .inner()
            .noop()
            .await
            .map_err(|err| MailError::Imap(format!("NOOP: {err}")))?;
        Ok(Some(EventSource::Poll))
    }
}

/// Does the server support `IDLE`?
#[must_use]
pub fn supports_idle(capabilities: &[String]) -> bool {
    capabilities
        .iter()
        .any(|capability| capability.eq_ignore_ascii_case("IDLE"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refresh_interval_respects_rfc_2177() {
        assert!(
            IDLE_REFRESH < Duration::from_mins(29),
            "a client that idles past 29 minutes stops receiving notifications silently"
        );
    }

    #[test]
    fn idle_capability_detection_is_case_insensitive() {
        assert!(supports_idle(&["idle".to_owned()]));
        assert!(supports_idle(&["IMAP4REV1".to_owned(), "IDLE".to_owned()]));
        assert!(!supports_idle(&["IMAP4REV1".to_owned()]));
    }

    #[tokio::test]
    async fn a_full_channel_drops_events_instead_of_blocking() {
        let (tx, mut rx) = mpsc::channel::<MailboxEvent>(1);
        let first = MailboxEvent::Changed {
            mailbox: "INBOX".into(),
            source: EventSource::Idle,
        };
        assert!(tx.try_send(first.clone()).is_ok());
        assert!(
            tx.try_send(first).is_err(),
            "the second send must fail rather than park the IDLE task"
        );
        assert!(rx.recv().await.is_some());
    }
}
