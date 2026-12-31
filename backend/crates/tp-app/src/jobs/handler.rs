//! The handler contract's vocabulary: what a job can *end as*, and what the
//! queue should do when its lease expires.
//!
//! The trait itself lives in [`crate::jobs::registry`], because WP-01 published
//! it there and every later package registers against it. This module adds the
//! richer return vocabulary of design-backend.md §8.5 without changing the
//! signature anybody has already written against.

use std::time::Duration;

/// How a job ended, from the handler's point of view.
///
/// The distinction between `Done` and `NoOp` looks pedantic and is not: a
/// handler that finds the work already done is *correct*, and a handler that
/// silently does nothing on every run is *broken*, and without separate outcomes
/// those two are the same green metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Terminal success. The work happened.
    Done,
    /// Terminal, but nothing happened — somebody else had already done it.
    /// Recorded distinctly so "silently did nothing" is visible.
    NoOp(&'static str),
    /// Reschedule. `after` is **authoritative** and overrides the backoff curve
    /// entirely; it is how provider guidance becomes behaviour (a Gmail
    /// `421 4.7.28` becomes `Snooze { after: 1h }`).
    ///
    /// A snooze does **not** consume an attempt. Only genuine errors do.
    Snooze {
        /// How long to wait.
        after: Duration,
        /// A stable code, so a snooze loop is diagnosable rather than mysterious.
        reason: &'static str,
    },
    /// Terminal failure that must not be retried, decided by the handler because
    /// only the handler knows why.
    Abandon {
        /// Human-readable, shown to an operator in the dead-letter view.
        reason: String,
    },
}

impl Outcome {
    /// The `job.outcome` discriminator this writes.
    #[must_use]
    pub const fn discriminator(&self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::NoOp(_) => "no_op",
            Self::Snooze { .. } => "snoozed",
            Self::Abandon { .. } => "abandoned",
        }
    }

    /// Did the job finish for good?
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        !matches!(self, Self::Snooze { .. })
    }
}

/// What the reaper does when a job's lease expires while it is `running`.
///
/// This is the single most consequential default in the queue. Getting it wrong
/// in the `Requeue` direction re-sends email that may already have been
/// delivered; getting it wrong in the `Quarantine` direction leaves recoverable
/// work sitting in a review queue. So it is per-kind, explicit, and the default
/// is the *recoverable* one — with the rule that anything which can put a
/// message on the wire must override it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseExpiry {
    /// Safe to run again from scratch. Back to `queued`.
    Requeue,
    /// **Not** safe to run again. To `expired`, and surfaced for human review.
    /// This is the setting for every job that can put a message on the wire
    /// (design-backend.md §9.4).
    Quarantine,
}

impl LeaseExpiry {
    /// The metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requeue => "requeue",
            Self::Quarantine => "quarantine",
        }
    }

    /// May the reaper put this back on the queue by itself?
    #[must_use]
    pub const fn is_automatic(self) -> bool {
        matches!(self, Self::Requeue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_no_op_is_reported_as_something_other_than_plain_success() {
        assert_eq!(Outcome::Done.discriminator(), "done");
        assert_eq!(
            Outcome::NoOp("already sent").discriminator(),
            "no_op",
            "a handler that silently does nothing must not look like one that worked"
        );
    }

    #[test]
    fn only_a_snooze_is_non_terminal() {
        assert!(Outcome::Done.is_terminal());
        assert!(Outcome::NoOp("x").is_terminal());
        assert!(
            Outcome::Abandon {
                reason: "the mailbox was disconnected".to_owned()
            }
            .is_terminal()
        );
        assert!(
            !Outcome::Snooze {
                after: Duration::from_hours(1),
                reason: "gmail_rate_4728"
            }
            .is_terminal()
        );
    }

    #[test]
    fn quarantine_is_never_automatic() {
        assert!(LeaseExpiry::Requeue.is_automatic());
        assert!(
            !LeaseExpiry::Quarantine.is_automatic(),
            "a job that may already have sent must wait for a human"
        );
        assert_eq!(LeaseExpiry::Quarantine.as_str(), "quarantine");
    }
}
