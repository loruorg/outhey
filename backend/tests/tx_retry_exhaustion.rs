//! What `tx::transaction` returns when its retries are exhausted.
//!
//! # Why this file exists (item 7)
//!
//! `DbError` used to carry a `TooManyRetries` variant, constructed on the line
//! after each retry loop in `crates/tp-db/src/tx.rs`. Control cannot arrive
//! there — the retry arm is guarded by `attempt + 1 < MAX_ATTEMPTS`, so on the
//! final attempt a retryable error falls to the plain `Err` arm and returns —
//! and nothing in `tp-api` or `tp-app` ever matched it. It was nevertheless
//! read as live by two separate agents, one of whom documented it that way.
//!
//! The variant is gone and both loops are now `loop` rather than
//! `for attempt in 0..MAX_ATTEMPTS`, so the shape of the code no longer offers
//! a post-loop line to misread. But deleting a variant only removes the
//! *misleading* answer; it does not record the *true* one anywhere executable.
//! The true one is a contract callers depend on and no test asserted:
//!
//! > When the retries are exhausted, the caller receives the **last attempt's
//! > own error**, unwrapped and unreplaced — the same SQLSTATE it arrived with,
//! > still classified by `DbError::is_retryable_serialization`.
//!
//! That is what makes `retention_run.error` legible: an operator reading it
//! sees `40P01`, not a sentinel that has thrown the SQLSTATE away.
//! `tests/retention_contention_reaches_the_sweep.rs` leans on exactly this when
//! it asserts `db.is_retryable_serialization()` on a sustained-contention
//! failure, but it reaches the property through the retention service and a
//! real deadlock, so it cannot distinguish "the loop returned the last error"
//! from "the loop returned something that happens to classify the same way".
//! This file asserts it on the helper directly, with an error it constructed
//! itself and can therefore recognise by identity.
//!
//! # Why the SQLSTATE is a nonce
//!
//! The closure returns `DbError::Serialization { sqlstate }` where `sqlstate`
//! is a per-run random string rather than a literal `"40P01"`. A test that
//! asserted `"40P01"` would still pass if the helper replaced the error with
//! any *other* `Serialization` carrying that same well-known code — which is
//! precisely the substitution the deleted variant would have made. A value
//! only this run's closure could have produced makes the assertion one of
//! identity, so "the error was passed through" and "an error of the same shape
//! was constructed" are no longer the same observation.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use sqlx::PgPool;
use tp_db::{DbError, WorkspaceScope, tx};

/// Mirrors `tx::MAX_ATTEMPTS`, which is private to `tp-db`.
///
/// Asserted against observed behaviour rather than trusted: `attempts` below
/// counts real closure invocations, so if the constant moves this test fails
/// on the count instead of silently measuring the wrong thing.
const MAX_ATTEMPTS: u32 = 3;

/// A `Serialization` error carrying a value only this run produced.
fn nonce_error(nonce: &str) -> DbError {
    DbError::Serialization {
        sqlstate: nonce.to_owned(),
    }
}

/// Exhausted retries return the final attempt's own error, not a sentinel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn exhausted_retries_return_the_last_attempts_own_error() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    let nonce = format!("X{:04}", std::process::id() % 10_000);
    let attempts = Arc::new(AtomicU32::new(0));

    let counter = Arc::clone(&attempts);
    let nonce_for_closure = nonce.clone();
    let result: Result<(), DbError> = tx::transaction(&pool, move |_conn| {
        let counter = Arc::clone(&counter);
        let nonce = nonce_for_closure.clone();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            // Retryable every time, so the loop can only end by exhausting.
            Err(nonce_error(&nonce))
        })
    })
    .await;

    // Leg 1: the loop really did run out of attempts rather than giving up
    // early. Without this, a helper that tried once and returned would satisfy
    // every assertion below for the wrong reason.
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        MAX_ATTEMPTS,
        "the closure must be invoked exactly MAX_ATTEMPTS times before the \
         error is returned; a smaller count means the retry arm stopped \
         matching (its guard is `is_retryable_serialization`), and a larger \
         one means the guard `attempt + 1 < MAX_ATTEMPTS` stopped bounding the \
         loop — which is how a sweep that already costs a full pass of the \
         registry per attempt starts costing unboundedly many"
    );

    let error = result.expect_err("a closure that always fails cannot commit");

    // Leg 2: the identity assertion. This is the line the deleted
    // `TooManyRetries` would have failed: it replaced the last attempt's error
    // with `attempts: 3` and no SQLSTATE at all.
    let DbError::Serialization { sqlstate } = &error else {
        panic!(
            "exhaustion must hand back the last attempt's own error. Got \
             {error:?}, which is not even a `Serialization` — so whatever the \
             loop returned, it was not what the closure raised. \
             `retention_run.error` is written from this value and an operator \
             greps it for a SQLSTATE."
        );
    };
    assert_eq!(
        sqlstate, &nonce,
        "the SQLSTATE must be the one *this run's* closure raised, not a \
         reconstructed or well-known one. A mismatch means the helper built a \
         fresh error to describe the exhaustion instead of passing the real \
         failure through, and the code the database actually reported is lost."
    );

    // Leg 3: what every caller in the tree actually branches on still holds
    // after exhaustion. `tx` itself uses this predicate as its retry guard and
    // `retention_contention_reaches_the_sweep.rs` asserts it on the sweep's
    // error, so an exhaustion error that failed to classify would turn
    // "try again" into "this table is broken".
    assert!(
        error.is_retryable_serialization(),
        "an exhausted retry is still contention. Got {error:?}"
    );
}

/// The scoped variant makes the same promise.
///
/// Not a copy for symmetry's sake: `scoped_transaction` has its own loop and
/// its own copy of the guard, and the two have already drifted once — item 6
/// found `queue::maintain_partitions` on the non-retrying path while its
/// sibling retried. A property asserted on one loop is not asserted on the
/// other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn scoped_exhaustion_also_returns_the_last_attempts_own_error() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = WorkspaceScope::system();

    let nonce = format!("Y{:04}", std::process::id() % 10_000);
    let attempts = Arc::new(AtomicU32::new(0));

    let counter = Arc::clone(&attempts);
    let nonce_for_closure = nonce.clone();
    let result: Result<(), DbError> = tx::scoped_transaction(&pool, &scope, move |_conn| {
        let counter = Arc::clone(&counter);
        let nonce = nonce_for_closure.clone();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(nonce_error(&nonce))
        })
    })
    .await;

    assert_eq!(
        attempts.load(Ordering::SeqCst),
        MAX_ATTEMPTS,
        "`scoped_transaction` must retry to the same bound as `transaction`"
    );

    let error = result.expect_err("a closure that always fails cannot commit");
    let DbError::Serialization { sqlstate } = &error else {
        panic!("exhaustion must hand back the last attempt's own error. Got {error:?}");
    };
    assert_eq!(
        sqlstate, &nonce,
        "the scoped loop must pass the real failure through too"
    );
}

/// A non-retryable error is returned on the **first** attempt, not retried.
///
/// The counter-proof for the test above. Both tests assert "the caller gets the
/// closure's own error"; only together do they show that the retry arm is
/// selecting on something. Without this one, a helper that had lost its guard
/// entirely — retrying nothing, returning immediately — would still pass the
/// identity assertions, and a unique violation would be indistinguishable from
/// a deadlock. `is_retryable_serialization`'s own doc calls this out: treating
/// a unique violation as retryable "is how a queue ends up spinning on a poison
/// row".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_non_retryable_error_is_not_retried_at_all() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    let attempts = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&attempts);
    let result: Result<(), DbError> = tx::transaction(&pool, move |_conn| {
        let counter = Arc::clone(&counter);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(DbError::Conflict {
                constraint: "tp_probe_poison_row".to_owned(),
            })
        })
    })
    .await;

    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "a `Conflict` will fail identically forever; retrying it is a spin. \
         More than one invocation means the retry guard stopped consulting \
         `is_retryable_serialization`"
    );
    let error = result.expect_err("a closure that always fails cannot commit");
    assert!(
        !error.is_retryable_serialization(),
        "got {error:?}, which the retry loop would have spun on"
    );
}
