//! A connection failure must not put the DSN's password in its own text.
//!
//! `SECURITY.md` puts "anything that discloses stored credentials in plaintext
//! — including through logs" in scope. `tp-db` logs `%error` at five places
//! that handle connection or runtime failures (`listen.rs:134`,
//! `migrate.rs:277`, `pool.rs:406`, `:461`, `:464`), so whether those errors
//! quote the DSN they were handed is a security question, not a curiosity.
//!
//! It was previously answered by *reasoning*: a **parse** error quotes the
//! input it choked on — which is exactly why `pool.rs`'s DSN parse arm was
//! changed to keep the parser's words out of `DbError::Config` — while a
//! **connection** error reports what failed rather than the string it was
//! given. That argument is sound and was never measured, and this file exists
//! because "sound and never measured" is how three separate leak audits in this
//! repo reached confident wrong answers.
//!
//! # What this pins, and what it does not
//!
//! It pins the *error text sqlx produces*, which is what those five `%error`
//! sites interpolate. It does NOT pin the logging sites themselves — a future
//! author who logs the DSN directly is not caught here. And it says nothing
//! about the parse arm, which is pinned separately in `tp-db`'s own tests: a
//! parse error genuinely does carry the input, which is why that path returns
//! an authored `&'static str` and sends the parser's message to the log.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

// Deliberately no `mod common;` and no `#[ignore]`. An earlier draft had both,
// carried over from the DB-backed tests this file sits beside — but it points at
// a closed port and never reaches a server, so it needs no database and no
// fixture. Gating it on `OUTHEY_TEST_DATABASE_URL` would have meant a security
// check that runs only under `--include-ignored`, i.e. not on a plain
// `cargo test` and not in any CI job without a database. It is cheap
// (sub-millisecond, no I/O beyond one refused connect), so it should run every
// time.

/// Distinctive enough that finding it in a haystack is unambiguous, and not a
/// substring of any host, database or user name this test builds.
const PASSWORD: &str = "zzq7-plaintext-password-canary-4f1e";

/// A DSN carrying the canary, pointed at a closed port so the connection is
/// **refused** rather than accepted or hung.
///
/// The first version of this pointed at the real test database with a wrong
/// password, on the reasoning that a rejected credential is the case most
/// likely to be echoed back. That fixture was wrong and the test said so
/// loudly: the container authenticates local connections with `trust`, so the
/// canary password was *accepted* and `expect_err` fired. A refused TCP
/// connection is the shape actually reached by `pool.rs:461`'s "database not
/// ready yet" retry loop, which is the site this test exists for.
fn dsn_with_canary_password() -> String {
    // Deliberately not derived from OUTHEY_TEST_DATABASE_URL: this must not
    // reach a live server, and a hard-coded closed port cannot drift into one.
    format!("postgres://outhey:{PASSWORD}@127.0.0.1:59999/outhey")
}

#[tokio::test]
async fn a_failed_connection_does_not_echo_the_password_it_was_given() {
    use sqlx::Connection as _;

    let dsn = dsn_with_canary_password();
    assert!(
        dsn.contains(PASSWORD),
        "the fixture must actually put the canary in the DSN, or this test is vacuous. Got {dsn}"
    );

    let error = sqlx::PgConnection::connect(&dsn).await.expect_err(
        "port 59999 must refuse the connection. If this fires, something is now listening \
             there and the test is measuring a live server's reply rather than a refused connect \
             — pick another closed port rather than deleting the assertion",
    );

    // `%error` renders `Display`. That is what the five logging sites interpolate.
    let rendered = format!("{error}");
    assert!(
        !rendered.contains(PASSWORD),
        "a connection error's Display carried the DSN's password. Five sites in `tp-db` log \
         this text with `%error`, and SECURITY.md puts plaintext credential disclosure through \
         logs in scope. If sqlx has started quoting the input, those sites need the same \
         treatment the DSN *parse* arm already got: an authored message on the error, and the \
         driver's words kept out of anything persisted. Got:\n{rendered}"
    );

    // `Debug` is rendered by `{:?}`, which `tracing`'s `?error` sigil uses and
    // which a panic message prints. Checked separately because the two
    // representations are not required to agree.
    let debugged = format!("{error:?}");
    assert!(
        !debugged.contains(PASSWORD),
        "a connection error's Debug carried the DSN's password. `?error` and panic messages \
         render Debug, so this is reachable even where Display is clean. Got:\n{debugged}"
    );
}
