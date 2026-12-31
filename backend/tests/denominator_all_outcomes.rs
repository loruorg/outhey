//! The denominator is *attempts*, so all three outcomes write the attempt.
//!
//! # The number this file exists to keep honest
//!
//! `analytics::measure_rule_window` builds the sample every protection rule
//! divides by from `message_event` rows of kind `'sent'`, and counts the
//! numerator out of `bounce`. `repo::message_event` states what `'sent'` means
//! in its own module header:
//!
//! > A transmission that reached the socket was attempted whatever the server
//! > then said, so the attempt is recorded for all three outcomes and the
//! > failure, if there was one, is recorded as its own event.
//!
//! The variant is documented as *"A transmission was handed to a transport. The
//! denominator."* — **`Sent` means attempted, not succeeded**, and the naming is
//! the whole trap. When only the accepted branch writes one, the denominator
//! silently becomes "sends that did not fail": the rate overstates, it can
//! exceed 100%, a rail that reads high pauses campaigns that are fine, and the
//! frozen evidence of the incident shows an operator a number that cannot be
//! real.
//!
//! # And the failure in the other direction
//!
//! Counting an attempt *twice* — a retried job, a compare-and-swap this worker
//! lost — inflates the denominator, so the rate reads **low**, and a rail that
//! reads low never fires at all. That is the more dangerous direction, which is
//! why every assertion about "the event is written" here has a matching one
//! about "only when the row actually moved".
//!
//! # The line these tests must not let anyone cross
//!
//! `mark_indeterminate` sits between the server's reply and the outcome being
//! durable. Everything inside its transaction extends the window in which a
//! crash leaves a delivered message with no record of delivery, so the block is
//! allowed exactly two writes and nothing else — no metering, no HTTP, no
//! suppression.
//!
//! These are source-shape tests: they read the send path's source and assert
//! its structure. None of them opens a database.
//!
//! # What is still not proven
//!
//! Recorded here rather than in a test. This file used to end in a
//! `what_these_tests_do_not_prove_is_stated_out_loud` test whose whole body was
//! an `eprintln!`. It asserted nothing, so it passed unconditionally, and
//! libtest captures the output of passing tests — so the notice it existed to
//! deliver was swallowed on exactly the runs that needed it. A caveat that
//! cannot fail cannot be kept honest, so it lives in the header, where it is
//! read and reviewed.
//!
//! Not one of the three transactions has ever committed here. No `sent` event
//! has been inserted from a failed or indeterminate outcome, RLS has not been
//! seen to admit one, and partition routing has not been seen to accept one.
//! Whether the rate this changes actually reads differently is unverified until
//! something runs it against a database.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

const SENDING: &str = include_str!("../crates/tp-app/src/services/sending.rs");
const SEND: &str = include_str!("../crates/tp-app/src/services/send.rs");
const ANALYTICS: &str = include_str!("../crates/tp-db/src/repo/analytics.rs");
const MESSAGE_EVENT: &str = include_str!("../crates/tp-db/src/repo/message_event.rs");
const ENGAGEMENT: &str = include_str!("../migrations/0122_engagement.sql");
const PARTITIONS: &str = include_str!("../migrations/0123_messaging_partitions.sql");

/// The three methods that commit an outcome for a transmission that happened.
///
/// Named once, here. A fourth outcome added to the send path and not added to
/// this list is a hole in the denominator, and the point of the list is that it
/// is the obvious place to notice that.
const OUTCOME_METHODS: [&str; 3] = ["mark_sent", "mark_failed", "mark_indeterminate"];

/// The body of one `SendingService` method, from its signature to the doc
/// comment of the next item.
fn method_body(name: &str) -> &'static str {
    let needle = format!("pub async fn {name}(");
    let start = SENDING
        .find(&needle)
        .unwrap_or_else(|| panic!("SendingService::{name} still exists"));
    let rest = &SENDING[start..];
    let end = rest
        .find("\n    /// ")
        .unwrap_or_else(|| panic!("another documented item follows {name}"));
    &rest[..end]
}

/// The pinned async block handed to `scoped_transaction` — everything that runs
/// inside the widened window.
fn transaction_body(name: &str) -> &'static str {
    let body = method_body(name);
    let start = body
        .find("Box::pin(async move {")
        .unwrap_or_else(|| panic!("{name} runs its writes in a pinned async block"));
    let rest = &body[start..];
    let end = rest
        .find("Ok(committed)")
        .unwrap_or_else(|| panic!("{name}'s transaction returns whether the row moved"));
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

// ── the attempt, on every outcome ───────────────────────────────────────────

/// Every outcome of a transmission records the attempt.
///
/// This is the defect this file was written for: the event used to be written
/// on the accepted branch alone, which made the denominator "sends that did not
/// fail".
#[test]
fn all_three_outcomes_write_the_attempt_event() {
    for name in OUTCOME_METHODS {
        let body = method_body(name);
        assert!(
            body.contains("message_event_repo::record"),
            "`{name}` does not write the `sent` attempt event. `sent` is the attempt, not the \
             success: leaving it out here makes the denominator \"sends that did not fail\", over \
             which the bounce rate overstates and can exceed 100%"
        );
        assert!(
            body.contains("SendEventKind::Sent"),
            "`{name}` writes an event of some other kind; the denominator is `sent`"
        );
    }
}

/// Row and event are one transaction, in all three.
///
/// Two statements on one connection are two independent statements: the first
/// can commit and the second fail, and the outcome row and the number derived
/// from it would then disagree for as long as the row exists.
#[test]
fn the_row_and_the_attempt_are_written_in_one_transaction() {
    for name in OUTCOME_METHODS {
        let body = method_body(name);
        assert!(
            body.contains("scoped_transaction"),
            "`{name}` no longer runs in a transaction; its row and its event can now disagree"
        );
        assert!(
            !body.contains("scope.acquire("),
            "`{name}` took a bare pooled connection again; two statements on one connection are \
             still two statements"
        );
        let tx = transaction_body(name);
        assert!(
            tx.contains(&format!("send_repo::{name}")),
            "`{name}`'s row update is no longer inside its transaction"
        );
        assert!(
            tx.contains("message_event_repo::record"),
            "`{name}`'s event insert is no longer inside its transaction, only inside the method"
        );
    }
}

/// The event is written only when the compare-and-swap actually moved the row.
///
/// A losing swap means another worker owns this send's outcome. Counting it
/// here too would double the denominator, and a denominator that reads high
/// makes the rate read low — the direction in which the rail never fires.
#[test]
fn the_attempt_is_counted_only_when_the_row_moved() {
    for name in OUTCOME_METHODS {
        let tx = transaction_body(name);
        let guard = tx
            .find("if committed")
            .unwrap_or_else(|| panic!("{name} guards its event on the swap having succeeded"));
        let record = tx
            .find("message_event_repo::record")
            .unwrap_or_else(|| panic!("{name} writes the event"));
        assert!(
            guard < record,
            "`{name}` writes its attempt event outside the `if committed` guard, so a send this \
             worker did not win — or a job that ran twice — would be counted again. An inflated \
             denominator makes the bounce rate read low, and a rail that reads low never fires"
        );
    }
}

/// One clock read stamps both writes, and it is the injected clock.
///
/// The row's timestamp and the event's `occurred_at` are the same fact. Two
/// reads could fall either side of a rollup window boundary, putting a send in
/// one window's numerator and another window's denominator.
#[test]
fn one_injected_clock_read_stamps_both_writes() {
    for name in OUTCOME_METHODS {
        let body = method_body(name);
        assert_eq!(
            body.matches("self.now()").count(),
            1,
            "`{name}` should read the clock exactly once and stamp both writes with it"
        );
        assert!(
            !body.contains("Utc::now()"),
            "`{name}` calls Utc::now(); the clock is injected and Utc::now() is banned"
        );
    }
}

// ── the window ──────────────────────────────────────────────────────────────

/// Nothing slow, remote or unrelated is inside any outcome transaction.
///
/// `mark_indeterminate` is the one that matters most: it is reached after the
/// terminating dot, so its transaction is inside the window a crash turns into
/// a delivered message with no record of it. Every name below is something that
/// has, in some codebase, been added "just here".
#[test]
fn the_outcome_transactions_hold_nothing_slow_remote_or_unrelated() {
    for name in OUTCOME_METHODS {
        let tx = transaction_body(name);
        for forbidden in [
            "self.meter",
            "BillingService",
            "Suppression",
            "reqwest",
            "sleep",
            "smtp_pool",
            "notify",
            "webhook",
            "bounce_repo",
        ] {
            assert!(
                !tx.contains(forbidden),
                "`{forbidden}` is inside `{name}`'s transaction. Everything in this block extends \
                 the window between the server's reply and a durable outcome"
            );
        }
    }
}

/// Each outcome transaction awaits exactly the statements it is allowed.
///
/// # Why this is not one number for all three
///
/// It used to be "exactly two: the row update and the event insert", and the
/// rule it encoded is about the **delivery window** — the interval between the
/// server accepting a message and us having recorded that it did, in which a
/// crash produces a delivered message nobody knows about. `mark_sent` and
/// `mark_indeterminate` both sit inside that window and are still held to two.
///
/// `mark_failed` does not. It runs after the receiver said **no**: there is no
/// delivered message for a rollback to lose, and its extra statement is the
/// `deferred` event for a `4.x.x` reply. That event has to be in *this*
/// transaction rather than a later one, because `RuleWindow::deferred` is a
/// numerator whose denominator is the `sent` event written beside it, and
/// because this method's compare-and-swap is the only thing stopping a job that
/// ran twice from counting one deferral twice — `message_event` is append-only
/// and, unlike `bounce`, has no unique index to fall back on.
///
/// The counts stay exact rather than becoming "at most". A fourth statement
/// added to `mark_failed` would be as unexamined as a third was, and the point
/// of the assertion is that adding one requires writing down why.
#[test]
fn each_outcome_transaction_awaits_exactly_what_it_is_allowed() {
    for (name, allowed) in [
        ("mark_sent", 2),
        ("mark_indeterminate", 2),
        ("mark_failed", 3),
    ] {
        assert_eq!(
            transaction_body(name).matches(".await").count(),
            allowed,
            "`{name}`'s transaction awaits a different number of statements than the {allowed} it \
             is allowed. For `mark_sent` and `mark_indeterminate` those are the row update and \
             the `sent` event, and nothing may join them inside the delivery window; for \
             `mark_failed` the third is the `deferred` event and there is no fourth"
        );
    }
}

/// `mark_failed`'s third statement is the deferral, and it is behind the same
/// compare-and-swap guard as the attempt.
///
/// The dangerous shape is not the extra write; it is an extra write that runs
/// when the swap lost. A `deferred` event written by a worker that does not own
/// this send — or by the second run of a retried job — is a numerator moving
/// with no denominator behind it, and `throttle_rate` acts on that numerator.
#[test]
fn the_deferral_is_the_only_thing_added_and_it_is_behind_the_swap() {
    let body = method_body("mark_failed");
    assert!(
        body.contains("SendEventKind::Deferred"),
        "mark_failed no longer builds the `deferred` event. Nothing else in the product writes \
         that kind, so `RuleWindow::deferred` — the numerator of `deferral_rate` and \
         `throttle_rate` — would be fed by nothing and read zero forever"
    );

    let tx = transaction_body("mark_failed");
    assert_eq!(
        tx.matches("message_event_repo::record").count(),
        2,
        "mark_failed's transaction writes a different number of events than the attempt plus its \
         deferral"
    );
    let guard = tx
        .find("if committed")
        .expect("mark_failed still guards on the swap");
    // The *last* event insert, so this cannot be satisfied by the attempt event
    // sitting behind the guard while the deferral escaped it.
    let deferred = tx
        .rfind("message_event_repo::record")
        .expect("mark_failed writes its events inside the transaction");
    assert!(
        guard < deferred,
        "the `deferred` event is written outside `mark_failed`'s `if committed` guard"
    );
    assert!(
        SENDING.contains("deferral: Option<&Deferral<'_>>"),
        "mark_failed no longer takes the deferral as an option. The pre-socket callers pass \
         `None`: a 4xx from AUTH or connect is not a transmission a receiver deferred, and \
         counting it would put a numerator against a denominator that never moved"
    );
}

/// A failure is never billed.
///
/// `Metric::EmailsSent` is defined at the successful handoff. A refused or
/// unknown outcome that metered would put a message nobody received on an
/// invoice.
#[test]
fn only_the_accepted_outcome_is_metered() {
    assert!(
        method_body("mark_sent").contains("self.meter("),
        "the accepted handoff is no longer metered"
    );
    for name in ["mark_failed", "mark_indeterminate"] {
        assert!(
            !method_body(name).contains("self.meter("),
            "`{name}` meters the send; a message the receiver refused, or one whose fate is \
             unknown, must not appear on an invoice"
        );
    }
}

// ── who the executor counts, and who it refuses to count ────────────────────

/// All three branches of `commit_outcome` pass an attribution.
///
/// An event with no `campaign_id` is worse than a lost dimension:
/// `analytics::active_scopes` picks the campaigns worth evaluating from
/// `select distinct campaign_id from message_event`, so an unattributed event
/// leaves its campaign unexamined by the evaluator entirely.
#[test]
fn every_branch_of_commit_outcome_counts_its_attempt() {
    let outcome = commit_outcome_body();
    let branches = [
        "WireKind::Accepted",
        "WireKind::Refused",
        "WireKind::Unknown",
    ];
    let mut at: Vec<usize> = branches
        .iter()
        .map(|branch| {
            outcome
                .find(branch)
                .unwrap_or_else(|| panic!("the {branch} branch exists"))
        })
        .collect();
    at.push(outcome.len());
    assert!(
        at.windows(2).all(|pair| pair[0] < pair[1]),
        "the three branches are no longer in accepted → refused → unknown order; these slices \
         would read the wrong arm"
    );

    // Each arm is read on its own, between its marker and the next. Searching
    // the whole body would let one branch's attribution satisfy another's.
    for (index, (branch, call)) in branches
        .iter()
        .zip(["attribution,", "Some(attribution),", "attribution,"])
        .enumerate()
    {
        let arm = &outcome[at[index]..at[index + 1]];
        assert!(
            arm.contains(call),
            "the {branch} branch does not hand `{call}` to its outcome write, so the transmission \
             it describes is missing from the denominator that every protection rule divides by"
        );
    }
}

/// A failure that never reached a socket is deliberately not counted.
///
/// `write_failed` is the pre-conversation path — assembly, DKIM signing,
/// connect, TLS, `AUTH` — and the row is still `claimed`. Nothing was offered
/// to a receiver, so there is no transmission to count. Counting it would
/// inflate the denominator, which makes the rate read low.
#[test]
fn a_failure_before_the_socket_is_not_an_attempt() {
    assert!(
        SEND.contains(".mark_failed(tenant, claim, None,"),
        "`write_failed` no longer passes `None` for the attribution. Its callers are all before \
         the conversation: nothing reached a receiver, and an attempt that never happened in the \
         denominator makes the bounce rate read low — the direction in which the auto-pause never \
         fires"
    );
    assert!(
        method_body("mark_failed").contains("attribution: Option<&SentAttribution>"),
        "mark_failed no longer distinguishes a refusal on the wire from a failure before it"
    );
}

/// A failed outcome write is still `Indeterminate`, never a retry.
///
/// The invariant most likely to be broken by widening these two methods into
/// transactions: an error path here must not take a message the server already
/// accepted and make it look like it never went out.
#[test]
fn widening_the_writes_added_no_road_back_to_the_queue() {
    assert!(
        SEND.contains("unwrap_or_else(|error| Disposition::Indeterminate {"),
        "the executor no longer downgrades a failed outcome write to Indeterminate"
    );
    let outcome = commit_outcome_body();
    for forbidden in ["send_repo::defer", "enqueue("] {
        assert!(
            !outcome.contains(forbidden),
            "`{forbidden}` appeared on the outcome-write path; a delivered message must never be \
             returned to the queue"
        );
    }
    assert!(
        outcome.contains("WireKind::Unknown") && outcome.contains(".mark_indeterminate("),
        "the post-dot-silence branch no longer routes to mark_indeterminate, which is the state \
         that is never retried; without it a delivered message can be sent a second time"
    );
}

// ── the contract with the schema and the rollup ─────────────────────────────

/// The kind these writes use is the kind the rule window samples.
#[test]
fn the_rule_window_divides_by_the_kind_all_three_write() {
    assert!(
        ANALYTICS.contains("e.kind = 'sent'"),
        "measure_rule_window no longer samples on kind = 'sent'; if the denominator moved, these \
         tests' premise moved with it"
    );
    assert!(
        ANALYTICS.contains("count(*) filter (where kind = 'sent')::int      as attempted"),
        "the fact rollup no longer counts `sent` as `attempted`"
    );
    assert!(
        MESSAGE_EVENT.contains("/// A transmission was handed to a transport. The denominator."),
        "the `Sent` variant's doc no longer says it is the attempt. `Sent` means attempted; if \
         that stops being written down, the next reader will assume it means succeeded and take \
         it back out of the failure paths"
    );
}

/// `'sent'` is a value `0122`'s check constraint permits, in the block that
/// defines `message_event` and not in a neighbouring table.
#[test]
fn the_kind_written_on_every_outcome_is_one_the_ddl_allows() {
    let start = ENGAGEMENT
        .find("create table message_event (")
        .expect("0122 still creates message_event");
    let rest = &ENGAGEMENT[start..];
    let end = rest
        .find(") partition by range (occurred_at);")
        .expect("message_event is still partitioned by range");
    let block = &rest[..end];
    let kind = block.find("kind").expect("kind is still a column");
    assert!(
        block[kind..].contains("'sent'"),
        "0122's kind check constraint no longer allows 'sent'"
    );
    assert!(
        PARTITIONS.contains("('message_event', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,"),
        "0123 no longer routes message_event by occurred_at monthly with one month behind and \
         three ahead. Every event written here is stamped with the injected clock's now, and \
         there is no default partition to absorb one that falls outside the runway"
    );
}
