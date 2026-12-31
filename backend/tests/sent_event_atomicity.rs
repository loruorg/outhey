//! `sent` the row and `sent` the event are one transaction, or the safety rail
//! reads a number that is not true.
//!
//! # Why this is a test and not a comment
//!
//! `message_event` rows of kind `sent` are the **denominator** of every
//! protection rule. If `scheduled_send` says `sent` and no event was written,
//! the denominator under-counts, the measured bounce rate reads *higher* than
//! reality, and the auto-pause either fires on a campaign that is fine or —
//! because `BOUNCE-CAMPAIGN` carries a `min_sample` — never fires at all. Two
//! statements on one connection are two independent statements: the first can
//! commit and the second fail. One transaction is the only shape where a send
//! is counted exactly when it is recorded.
//!
//! # The constraint pulling the other way
//!
//! Everything inside that transaction sits inside the window between the
//! server's `2xx` being read and the outcome being durable — the window in
//! which a crash leaves a delivered message with no record of delivery. So the
//! transaction must contain the two writes and **nothing else**: no metering,
//! no suppression, no HTTP, no sleep. These tests hold that line, because the
//! natural way to break it is to add "just one more" write inside the block.
//!
//! # And the rule that outranks both
//!
//! A failure here must never make a delivered message look retryable. The
//! rollback leaves the row in `sending`, `mark_sent` returns `Err`, and the
//! executor turns that into `Indeterminate` — the state that is never retried.
//! That was already true when `mark_sent` was a single statement; these tests
//! check that widening it to a transaction did not quietly add a road back to
//! the queue.
//!
//! These are source-shape tests: they read the send path's source and assert
//! its structure. None of them opens a database, so none of them can prove the
//! transaction commits.
//!
//! # What is still not proven
//!
//! Recorded here rather than in a test. This file used to end in a
//! `what_these_tests_do_not_prove_is_stated_out_loud` test whose whole body was
//! an `eprintln!`. It asserted nothing, so it passed unconditionally, and
//! libtest captures the output of passing tests — so the notice it existed to
//! deliver was swallowed on exactly the runs that needed it. A caveat that
//! cannot fail cannot be kept honest, so it lives in the header.
//!
//! Every assertion below reads source text. None executes a transaction, so
//! whether the insert commits, whether RLS admits it under the worker's scope,
//! and whether partition routing accepts `occurred_at` are all unverified here.
//! `tests/sent_event_schema.rs` narrows the first of those without a database
//! and closes it entirely when `OUTHEY_TEST_DATABASE_URL` is set and the run
//! includes ignored tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

const SENDING: &str = include_str!("../crates/tp-app/src/services/sending.rs");
const SEND: &str = include_str!("../crates/tp-app/src/services/send.rs");

/// The body of `SendingService::mark_sent`, from its signature to the doc
/// comment of the next item.
fn mark_sent_body() -> &'static str {
    let start = SENDING
        .find("pub async fn mark_sent(")
        .expect("SendingService::mark_sent still exists");
    let rest = &SENDING[start..];
    let end = rest
        .find("\n    /// ")
        .expect("another documented item follows mark_sent");
    &rest[..end]
}

/// The closure body handed to `scoped_transaction` — everything that runs
/// inside the widened window.
fn transaction_body() -> &'static str {
    let body = mark_sent_body();
    let start = body
        .find("Box::pin(async move {")
        .expect("the transaction body is a pinned async block");
    let rest = &body[start..];
    let end = rest
        .find("\n        })\n        .await")
        .expect("the transaction block is closed and awaited");
    &rest[..end]
}

/// The body of `SendExecutor::commit_outcome`.
fn commit_outcome_body() -> &'static str {
    let start = SEND
        .find("async fn commit_outcome(")
        .expect("commit_outcome still exists");
    let rest = &SEND[start..];
    let end = rest
        .find("\n    // ── the ceiling")
        .expect("the ceiling section still follows commit_outcome");
    &rest[..end]
}

// ── atomicity ───────────────────────────────────────────────────────────────

/// The row update and the event insert are in one transaction.
#[test]
fn the_row_and_the_event_are_written_in_one_transaction() {
    let body = mark_sent_body();
    assert!(
        body.contains("scoped_transaction"),
        "mark_sent no longer runs in a transaction; the sent row and the sent event can now \
         disagree, which is exactly the under-count the auto-pause cannot survive"
    );
    assert!(
        body.contains("send_repo::mark_sent"),
        "mark_sent no longer commits the row"
    );
    assert!(
        body.contains("message_event_repo::record"),
        "mark_sent no longer writes the `sent` event, so the protection rules have no \
         denominator and the auto-pause can never fire"
    );
    let tx = transaction_body();
    assert!(
        tx.contains("send_repo::mark_sent") && tx.contains("message_event_repo::record"),
        "both writes must be inside the transaction, not merely inside the method"
    );
}

/// A bare pooled connection is not enough and must not come back.
#[test]
fn mark_sent_does_not_take_a_connection_of_its_own() {
    assert!(
        !mark_sent_body().contains("scope.acquire("),
        "mark_sent acquired a connection again; two statements on one connection are still two \
         statements"
    );
}

/// The event is written only when the compare-and-swap actually moved the row.
///
/// A losing swap means another worker owns this send's outcome. Writing the
/// event anyway would double-count the denominator, which is the same class of
/// lie as not writing it at all — just in the other direction.
#[test]
fn the_event_is_written_only_when_the_row_moved() {
    let tx = transaction_body();
    let guard = tx
        .find("if committed {")
        .expect("the event insert is guarded on the swap having succeeded");
    let record = tx
        .find("message_event_repo::record")
        .expect("the event insert is present");
    assert!(
        guard < record,
        "the `sent` event is written outside the `if committed` guard, so a send this worker \
         did not win would still be counted"
    );
}

/// Both writes describe the same instant.
///
/// `scheduled_send.sent_at` and the event's `occurred_at` are the same fact. A
/// second clock read could put them either side of a rollup window boundary,
/// so a send would be in the numerator's window and not the denominator's.
#[test]
fn one_clock_read_stamps_both_writes() {
    let body = mark_sent_body();
    assert_eq!(
        body.matches("self.now()").count(),
        1,
        "mark_sent should read the clock exactly once and stamp both writes with it"
    );
    assert!(
        !body.contains("Utc::now()"),
        "the clock is injected; Utc::now() is banned"
    );
}

// ── the window ──────────────────────────────────────────────────────────────

/// Nothing slow, remote or unrelated is inside the transaction.
///
/// The block is allowed exactly two awaited writes. Every name below is
/// something that has, in some codebase, been added "just here": a counter, a
/// suppression, an HTTP call, a wait.
#[test]
fn the_transaction_holds_only_the_two_writes() {
    let tx = transaction_body();
    for forbidden in [
        "self.meter",
        "BillingService",
        "Suppression",
        "reqwest",
        "sleep",
        // `smtp_code` is data the row already carries and is fine; dialling is
        // not.
        "smtp_pool",
        "notify",
        "webhook",
    ] {
        assert!(
            !tx.contains(forbidden),
            "`{forbidden}` is inside the send transaction. Everything in this block extends the \
             window between the server's 2xx and a durable outcome, which is the window a crash \
             turns into a delivered message with no record of it."
        );
    }
    assert_eq!(
        tx.matches(".await").count(),
        2,
        "the transaction should await exactly two things: the row update and the event insert"
    );
}

/// Metering stays outside, and still cannot fail the send.
#[test]
fn metering_runs_after_the_commit_and_is_still_swallowed() {
    let body = mark_sent_body();
    let commit = body
        .find(".await?;")
        .expect("the transaction is awaited with `?`");
    let meter = body.find("self.meter(").expect("the send is still metered");
    assert!(
        commit < meter,
        "metering moved before the commit; it opens its own transaction and can talk to a \
         billing provider, neither of which belongs in the delivery window"
    );
    // `meter` returns nothing and logs its own failure — the message has
    // already left, so a counter must never fail the caller.
    let meter_fn = SENDING
        .find("async fn meter(")
        .expect("the metering helper still exists");
    let signature_end = SENDING[meter_fn..]
        .find('{')
        .expect("the helper has a body");
    let signature = &SENDING[meter_fn..meter_fn + signature_end];
    assert!(
        !signature.contains("Result"),
        "meter now returns a Result; a failed counter must not be able to fail a send that \
         physically happened"
    );
}

// ── no new road back to the queue ───────────────────────────────────────────

/// A failed outcome write is still `Indeterminate`, never a retry.
///
/// This is the invariant the widened transaction is most likely to break: an
/// error path added here would take a message the server already accepted and
/// make it look like it never went out.
#[test]
fn a_failed_outcome_write_is_still_indeterminate() {
    assert!(
        SEND.contains("unwrap_or_else(|error| Disposition::Indeterminate {"),
        "the executor no longer downgrades a failed outcome write to Indeterminate; a \
         transaction failure could now be reported as a failure the planner may retry"
    );
    let outcome = commit_outcome_body();
    for forbidden in ["send_repo::defer", "mark_failed(tenant, claim, \"outcome"] {
        assert!(
            !outcome.contains(forbidden),
            "`{forbidden}` appeared on the outcome-write path; a delivered message must never \
             be returned to the queue"
        );
    }
}

/// The accepted branch is the only one that writes a `sent` **row**.
///
/// Not the only one that writes a `sent` *event*: `sent` is the attempt event
/// and all three outcomes record one — see `tests/denominator_all_outcomes.rs`,
/// which owns that half. What must stay confined to this branch is
/// `mark_sent` itself, because it is the call that moves `scheduled_send` to
/// `sent` and meters the message. A refused send that reached it would be
/// billed and reported as delivered.
#[test]
fn only_an_accepted_transmission_is_marked_sent() {
    let outcome = commit_outcome_body();
    let accepted = outcome
        .find("WireKind::Accepted")
        .expect("the accepted branch exists");
    let refused = outcome
        .find("WireKind::Refused")
        .expect("the refused branch exists");
    let mark_sent = outcome
        .find(".mark_sent(")
        .expect("the accepted branch marks the row sent");
    assert!(
        accepted < mark_sent && mark_sent < refused,
        "mark_sent is no longer confined to the accepted branch"
    );
}

/// The attribution the event is stamped with comes from the row the executor
/// already read, not from a second query.
///
/// Two reads could disagree — a campaign edited between them — and the event
/// would then attribute the send to something other than what went out.
#[test]
fn the_attribution_comes_from_the_assembled_row() {
    for field in [
        "campaign_id: assembled.row.campaign_id",
        "step_index: assembled.row.step_index",
        "variant_id: assembled.row.variant_id",
        "lead_id: assembled.row.lead_id",
        "mailbox_id: request.mailbox_id",
        "send_attempt_id: Some(attempt_id)",
    ] {
        assert!(
            SEND.contains(field),
            "the sent event's attribution no longer reads `{field}` off the assembled row"
        );
    }
}
