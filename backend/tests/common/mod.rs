//! The shared harness for `backend/tests/`.
//!
//! `tests/` is a flat list of ~130 independent binaries, and before this module
//! existed each one carried its own copy of the scaffolding. That is not a
//! tidiness complaint. The suite was run against a real Postgres for the first
//! time on 2026-08-09 and 43 tests failed; **33 of those 43 were the duplicated
//! scaffolding, not the product**:
//!
//! * Fifteen files defined their own `ctx_with_database`, and exactly one of
//!   them attached a keyring. The other fourteen built a keyring-less context,
//!   so anything that sealed a column died with `NoKeyring`.
//! * Twelve-odd files defined their own registration fixture, every one of them
//!   randomising the *email* and hardcoding `workspace_name: Some("Acme")`. The
//!   slug is derived from the name, `cargo test` runs test binaries in
//!   parallel, and they therefore raced for the slug `acme` —
//!   29 `workspace_slug_key` violations.
//!
//! The second one is a fixture bug and not a product bug.
//! `IdentityService::register` calls `unique_slug` (identity.rs:2065), which
//! tries the base name, then `-2`..`-64`, then a fallback that cannot collide.
//! It has a documented TOCTOU window between `slug_is_free` and `insert`, and
//! the partial unique index `workspace_slug_key` is the real enforcement. The
//! fix belongs here: hand `register` a name nothing else in the run will
//! produce, and the first `slug_is_free` probe succeeds — the racy retry ladder
//! is never entered at all.
//!
//! ## Using it
//!
//! ```ignore
//! mod common;
//!
//! #[tokio::test]
//! #[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
//! async fn the_thing_persists() {
//!     let ctx = common::ctx_with_database(common::require_database_url());
//!     let owner = common::register_owner(&ctx, "thing").await;
//!     // …
//! }
//! ```
//!
//! ## Why `#[ignore]` and a panicking `require_database_url`
//!
//! The convention this replaces was `eprintln!("skipped: …"); return;`. It is
//! unsound twice over. A bare `return` from a `#[test]` body is a **pass**, so
//! 147 database-gated tests reported `ok` for the life of the project without
//! executing a line of their subject. And libtest captures the output of
//! passing tests, so the `eprintln!` that was supposed to make that visible is
//! swallowed: grepping a full run for `skipped:` returns zero hits unless you
//! remember `-- --nocapture`. A skip notice nobody can see is not a notice.
//!
//! libtest has no runtime "skipped" outcome to reach for, so honesty has
//! exactly two available shapes — do not run the test, or fail. This harness
//! uses both, because each one covers the other's hole:
//!
//! * [`macro@ignore`]-ing the test moves the count into the summary line
//!   (`N passed; M failed; K ignored`), which libtest prints **unconditionally
//!   and uncaptured**. That is the fix for invisibility: `147 ignored` cannot
//!   be missed, whereas 147 invisible passes were missed for months. Making
//!   them fail instead is not an option — the `check` CI job deliberately runs
//!   with no database, and a suite that goes red for a missing dependency
//!   teaches people to ignore red suites.
//! * [`require_database_url`] then **panics** when the variable is unset. This
//!   matters for the run that opted in. `cargo test -- --include-ignored`
//!   against a workflow whose DSN got renamed would otherwise re-enact the
//!   original bug inside the one job that is supposed to be the real
//!   assurance: every gated test would fall through its `else` arm and report
//!   `ok`. Once a test has been *selected* to run, a missing database is an
//!   error, not a shrug.
//!
//! So: `cargo test --workspace` is honest about what it did not do, and
//! `cargo test --workspace -- --include-ignored` is honest about what it could
//! not do. Neither can quietly pass.

// This module is compiled into every test binary that declares `mod common;`,
// and no binary uses all of it, so `dead_code` would fire in almost all of
// them — and CI runs clippy with `-D warnings`.
#![allow(dead_code)]
// Same posture as the test files themselves: a fixture that cannot reach its
// database should abort the test loudly, and `expect` is how it says so.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]
// One `eprintln!`, in `register_owner`, and it is the opposite of the retired
// `eprintln!("skipped: …")` convention that this allow was removed from 82 other
// test files for: it fires only when the fixture actually retried a signup the
// product refused, and the test still runs and still asserts. A retry nobody can
// see is how a suite starts leaning on one.
#![allow(
    clippy::print_stderr,
    reason = "register_owner announces every signup retry it had to make"
)]

use std::sync::Arc;

use secrecy::{ExposeSecret as _, SecretString};
use tokio_util::sync::CancellationToken;
use tp_app::services::identity::{ClientInfo, IdentityService, Registered, Registration};
use tp_app::{AppConfig, AppCtx, CtxParts};
use tp_db::crypto::master::Keyring;
use tp_domain::clock::{Clock, TestClock};

/// The environment variable every database-backed test is gated on.
pub(crate) const DATABASE_URL_VAR: &str = "OUTHEY_TEST_DATABASE_URL";

/// The DSN for the test database, if this run was given one.
///
/// Prefer [`require_database_url`]. This exists for the handful of tests that
/// legitimately branch on whether a database is present — asserting, for
/// instance, that a code path behaves the same either way.
#[must_use]
pub(crate) fn database_url() -> Option<String> {
    std::env::var(DATABASE_URL_VAR).ok()
}

/// The DSN for the test database, or a panic saying how to supply one.
///
/// # Panics
///
/// When `OUTHEY_TEST_DATABASE_URL` is unset. That is deliberate and is the
/// point of the function — see the module header. A test that calls this must
/// also carry `#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]`, so the default
/// `cargo test` never reaches it and reports it as ignored instead.
#[must_use]
pub(crate) fn require_database_url() -> String {
    std::env::var(DATABASE_URL_VAR).unwrap_or_else(|_| {
        panic!(
            "{DATABASE_URL_VAR} is unset, but this test was selected to run.\n\
             \n\
             Database-backed tests are `#[ignore]`d so that a plain `cargo test`\n\
             reports them as ignored rather than silently passing without a\n\
             database. If you ran with `--ignored` or `--include-ignored`, you\n\
             asked for them, so a missing DSN is an error rather than a skip.\n\
             \n\
             Start one and point at it, for example:\n\
             \x20 docker run -d --network host -e POSTGRES_USER=outhey \\\n\
             \x20   -e POSTGRES_PASSWORD=outhey -e POSTGRES_DB=outhey \\\n\
             \x20   -e PGPORT=54321 postgres:17-alpine\n\
             \x20 cargo run --bin outhey -- migrate\n\
             \x20 export {DATABASE_URL_VAR}=postgres://outhey:outhey@127.0.0.1:54321/outhey"
        )
    })
}

/// The keyring the harness installs, derived from the configuration's own keys.
///
/// Built from `config.security.encryption_keys` rather than from a literal, so
/// it agrees with whatever the caller configured by construction. This is the
/// same call the binary makes at boot, which is the point: a fixture that
/// derives its keyring differently from production is a fixture that can pass
/// while production cannot open its own rows.
///
/// # Panics
///
/// If the configuration carries no usable key, which would be a bug in
/// [`AppConfig::for_tests`] rather than in the caller.
#[must_use]
pub(crate) fn keyring_for(config: &AppConfig) -> Keyring {
    Keyring::from_versions(
        config
            .security
            .encryption_keys
            .iter()
            .map(|key| (key.version, key.material.expose_secret().as_bytes())),
    )
    .expect("the test configuration carries a usable encryption key")
}

/// A context on a real database: **keyring installed**, clock frozen,
/// registration enabled.
///
/// This is the one every database-backed test should use.
///
/// Registration is enabled because `AppConfig::for_tests` disables it and a
/// database-backed test that cannot create its own account is useless. Eleven
/// of the fifteen hand-rolled copies already set this; the other four never
/// register, so it is inert for them.
#[must_use]
pub(crate) fn ctx_with_database(url: impl Into<String>) -> AppCtx {
    TestCtx::on(url).build()
}

/// The adjustable form of [`ctx_with_database`], for the few tests that need a
/// different pool size, public URL or OAuth client.
#[derive(Debug)]
pub(crate) struct TestCtx {
    config: AppConfig,
    clock: Arc<dyn Clock>,
    keyring: bool,
}

impl TestCtx {
    /// A builder pointed at `url`, pre-set the way [`ctx_with_database`] leaves
    /// it.
    #[must_use]
    pub(crate) fn on(url: impl Into<String>) -> Self {
        let mut config = tp_api::test_support::config();
        config.database.url = SecretString::from(url.into());
        config.security.disable_registration = false;
        // `AppConfig::for_tests` is tuned for the ~900 unit tests that point at
        // the dead DSN `127.0.0.1:1`: `acquire_timeout` and `connect_timeout`
        // are both 50 ms so that a test which touches the database *by
        // accident* fails loudly instead of hanging. That is the right default
        // there and the wrong one here, because these tests connect on
        // purpose — and 50 ms is not a connection budget, it is a coin flip.
        //
        // Measured, not guessed. `outhey doctor` against a local
        // `postgres:17-alpine` on this machine reports "PostgreSQL 17.10
        // answered in 334 ms" — a TCP connect, a SCRAM-SHA-256 handshake and
        // the pool's after-connect `set_config` round trip, none of which fit
        // in 50 ms. Every one of the nine `crm_api_board` tests failed in
        // 1.05 s total against a freshly migrated database, all with the same
        // `AuthError::Db` whose `Display` is the single opaque word "database
        // error", and Postgres logged nothing at all because no statement ever
        // reached it. That message is indistinguishable from a product bug and
        // has already been triaged as one.
        //
        // `max_connections` goes to 8 for a related reason: `for_tests` sets 2,
        // and `Plan::run_scoped` holds the claim's connection while the service
        // it wraps opens its own transaction, so a single in-flight idempotent
        // write already wants both of them. Nothing here opens eight; with
        // `min_connections` at 0 the pool only ever creates what a test asks
        // for, so this is headroom rather than eight sockets per context.
        config.database.max_connections = Some(8);
        config.database.acquire_timeout = std::time::Duration::from_secs(10);
        config.database.connect_timeout = std::time::Duration::from_secs(10);
        Self {
            config,
            clock: Arc::new(TestClock::frozen()),
            keyring: true,
        }
    }

    /// Adjust the configuration before the context is built.
    #[must_use]
    pub(crate) fn with_config(mut self, adjust: impl FnOnce(&mut AppConfig)) -> Self {
        adjust(&mut self.config);
        self
    }

    /// Replace the frozen clock.
    #[must_use]
    pub(crate) fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Run on the real wall clock, for tests whose subject compares an instant
    /// it produced itself against `now`.
    #[must_use]
    pub(crate) fn with_system_clock(self) -> Self {
        self.with_clock(Arc::new(tp_domain::clock::SystemClock))
    }

    /// Build without a keyring, for the tests whose subject *is* the
    /// no-keyring refusal.
    #[must_use]
    pub(crate) fn without_keyring(mut self) -> Self {
        self.keyring = false;
        self
    }

    /// The configuration as it stands, for assertions about it.
    #[must_use]
    pub(crate) fn config(&self) -> &AppConfig {
        &self.config
    }

    /// Assemble the context.
    ///
    /// # Panics
    ///
    /// Only if the DSN does not parse — a lazy pool makes no connection here,
    /// so an unreachable database surfaces later, at the first query, rather
    /// than as a panic in scaffolding.
    #[must_use]
    pub(crate) fn build(self) -> AppCtx {
        let pool = tp_db::connect_lazy(&self.config.database, tp_db::Roles::SERVE)
            .expect("the test DSN parses");
        // Derived before `self.config` moves into the parts, so the keyring is
        // built from the very configuration the context will carry rather than
        // from a second copy that could drift away from it.
        let keyring = self.keyring.then(|| Arc::new(keyring_for(&self.config)));
        let mut parts =
            CtxParts::new(pool, self.config, CancellationToken::new()).with_clock(self.clock);
        if let Some(keyring) = keyring {
            parts = parts.with_keyring(keyring);
        }
        AppCtx::build(parts)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The non-superuser probe role
// ─────────────────────────────────────────────────────────────────────────────
//
// `tests/rls_posture.rs` asks whether the *schema* is hardened.
// `rls_system_scope.rs`, `rls_sweep_descent.rs` and `rls_signed_download.rs` ask
// the question underneath it: does a statement still see its rows when the
// connection cannot bypass row-level security? None of them can be answered as
// the database owner, because a forced policy still binds the owner only when
// the owner is not also `SUPERUSER`/`BYPASSRLS` — and the bundled deployment's
// account is both. So all three files connect as one shared, deliberately
// unprivileged login role, and all three used to create it with their own copy
// of the same nine lines.
//
// # The race those copies had, measured
//
// `CREATE ROLE` is check-then-insert, and the check is not under the insert's
// lock. Eight concurrent `create role outhey_rls_probe …` against a
// PostgreSQL 17 on 2026-08-11, three rounds of eight:
//
// | outcome | count |
// |---|---|
// | `CREATE ROLE` (won) | 3 |
// | SQLSTATE **23505** — `duplicate key value violates unique constraint "pg_authid_rolname_index"` | 15 |
// | SQLSTATE 42710 — `role … already exists` | 6 |
//
// All three copies tolerated **42710 only**. 23505 is the outcome of losing the
// race proper — two sessions both passed the existence check, one inserted
// first — and every one of those fifteen was treated as "this database will not
// let me create a role", which is the `None` arm, which is the panic
// *"could not create a non-superuser login role"*. That is why the suite showed
// two passes and one loser: not a database that refuses, a race.
//
// # The fix, and what it does not do
//
// Serialise on an advisory lock, re-check inside it, and create at most once.
// The same three rounds of eight, with the lock: **3 created, 21 skipped, zero
// errors**.
//
// The refusal is untouched and must stay untouched. Losing a race and being
// genuinely unable to create a role are different facts, and only the first one
// is now absorbed: if the role does not exist and cannot be created, this still
// returns `None`, and the callers still panic rather than falling back to the
// owner. A fallback would let all three files pass on the broken code.
//
// Two honest limits on the lock:
//
//   * An advisory lock is scoped to a **database**; a role is scoped to the
//     **cluster**. Every binary in this suite points at one database, so the
//     lock covers them, but it cannot serialise against a session on another
//     database of the same cluster. That is why the error arm below re-probes
//     `pg_roles` instead of trusting the lock: the lock removes the noise, the
//     re-probe is what makes the function correct.
//   * `serial_test` would not do this job. It serialises within one test
//     binary, and these are four binaries `cargo test` runs concurrently.

/// The login role the RLS files authenticate as.
pub(crate) const RESTRICTED_ROLE: &str = "outhey_rls_probe";

/// Its password. A throwaway on a test database; it is never written to a file
/// any deployment reads.
pub(crate) const RESTRICTED_PASSWORD: &str = "rls_probe";

/// Creating the probe role, as a literal so no dynamic-SQL exemption is needed.
///
/// `sqlx::query` takes a statically known string precisely so that dynamic SQL
/// has to be opted into with `AssertSqlSafe` and a written audit; a role name
/// and password that are compile-time constants need neither, and spelling them
/// twice is cheaper than an exemption. Each RLS file's
/// `the_probe_role_literals_match_the_constants` pins the two spellings
/// together so they cannot drift into "created one role, connected as another".
pub(crate) const CREATE_PROBE_ROLE_SQL: &str =
    "create role outhey_rls_probe login password 'rls_probe' in role outhey_app";

/// The advisory-lock key that serialises probe-role creation.
///
/// `0x7EA1_9112`, one past the migration runner's `0x7EA1_9111`
/// (`crates/tp-db/src/migrate.rs`). Deliberately a different key: an operator
/// staring at `pg_locks` because something is stuck must be able to tell a
/// migration apart from a test fixture. Single-key space, like the migration
/// lock and unlike the `(classid, objid)` pair the runtime singletons use.
const PROBE_ROLE_LOCK_KEY: i64 = 0x7EA1_9112;

/// Is the probe role there?
///
/// A failed probe answers "no", which routes to the create attempt, which fails
/// too, which produces the caller's refusal. Errors here therefore lose no
/// loudness — they arrive one step later with a better message.
async fn probe_role_exists(pool: &sqlx::PgPool) -> bool {
    sqlx::query_scalar::<_, bool>("select exists (select 1 from pg_roles where rolname = $1)")
        .bind(RESTRICTED_ROLE)
        .fetch_one(pool)
        .await
        .unwrap_or(false)
}

/// Create the probe role at most once across every binary in the run.
///
/// `create role` is transactional in PostgreSQL — measured 2026-08-11:
/// `begin; create role …; rollback;` leaves `pg_roles` with no such row — so
/// the whole check-and-create fits inside one transaction, and
/// `pg_advisory_xact_lock` releases when it ends however it ends. A session
/// lock would have to be released by hand, and these pools hand their
/// connections back for reuse, so a leaked session lock would wedge the next
/// binary rather than this one.
async fn ensure_probe_role(pool: &sqlx::PgPool) -> bool {
    if probe_role_exists(pool).await {
        return true;
    }

    let Ok(mut tx) = pool.begin().await else {
        return false;
    };
    if sqlx::query("select pg_advisory_xact_lock($1)")
        .bind(PROBE_ROLE_LOCK_KEY)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return false;
    }

    // Re-check *inside* the lock. The fast path above ran before it, so by now
    // the winner may have committed.
    let held =
        sqlx::query_scalar::<_, bool>("select exists (select 1 from pg_roles where rolname = $1)")
            .bind(RESTRICTED_ROLE)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(false);
    if held {
        let _ = tx.rollback().await;
        return true;
    }

    if sqlx::query(CREATE_PROBE_ROLE_SQL)
        .execute(&mut *tx)
        .await
        .is_ok()
    {
        return tx.commit().await.is_ok();
    }

    // A failed statement aborts the transaction, so nothing further can be asked
    // of `tx`. Roll back and put the question to a fresh connection: whatever
    // the error was, the only thing that matters is whether the role is there
    // now. `42501` (no CREATE ROLE privilege) answers no and the caller refuses;
    // `23505` from a racer on another database answers yes and the run proceeds.
    let _ = tx.rollback().await;
    probe_role_exists(pool).await
}

/// A DSN for [`RESTRICTED_ROLE`], creating the role if this database allows it.
///
/// `None` means the role is absent and could not be created. Callers must treat
/// that as a **failure**, not a skip: every assertion in the RLS files passes as
/// the database owner whether or not the defect under test is fixed, so falling
/// back to the owner would turn the file into a hollow green.
pub(crate) async fn restricted_probe_dsn(pool: &sqlx::PgPool, owner_dsn: &str) -> Option<String> {
    if !ensure_probe_role(pool).await {
        return None;
    }

    // Swap the credentials in the owner DSN so host, port and database follow
    // whatever the caller configured rather than being guessed.
    let (scheme, rest) = owner_dsn.split_once("://")?;
    let tail = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
    Some(format!(
        "{scheme}://{RESTRICTED_ROLE}:{RESTRICTED_PASSWORD}@{tail}"
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

/// A token that no other test, binary or run will produce.
///
/// A UUIDv7's leading twelve hex digits are a millisecond timestamp, so a
/// *prefix* of one is a clock reading and collides freely between binaries
/// started together — a mistake this suite has already made and paid for (see
/// the note in `tests/entitlement_enforcement.rs`). The whole 32-character
/// simple form carries the random tail, so use all of it.
#[must_use]
pub(crate) fn unique_token() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

/// A workspace name whose derived slug cannot collide with another test's.
///
/// The slug comes from the name via `tp_db::repo::workspace::slugify`, which
/// lowercases, replaces runs of non-alphanumerics with a single `-`, and
/// truncates to 60 characters — the ceiling in the `slug` CHECK added by
/// migration 0004. `label` is therefore clipped to 20 slug-safe characters so
/// that the 32-character unique token always survives that truncation intact;
/// a name that got truncated *through* its unique part would reintroduce
/// exactly the collision this exists to prevent.
#[must_use]
pub(crate) fn unique_workspace_name(label: &str) -> String {
    let clipped: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || c.is_ascii_whitespace())
        .take(20)
        .collect();
    let clipped = clipped.trim();
    let label = if clipped.is_empty() { "Test" } else { clipped };
    format!("{label} {}", unique_token())
}

/// An address in the reserved `.example` domain, unique to this call.
#[must_use]
pub(crate) fn unique_email(label: &str) -> String {
    let clipped: String = label
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(20)
        .collect();
    let label = if clipped.is_empty() {
        "test".to_owned()
    } else {
        clipped.to_lowercase()
    };
    format!("{label}-{}@acme.example", unique_token())
}

/// The password every fixture registers with.
///
/// Three words and 23 characters, so it clears `password_min_length` (12) and
/// is not in any breach list the configured check consults.
pub(crate) const FIXTURE_PASSWORD: &str = "bicycle harbour lantern";

/// Every message in an error's `source()` chain, outermost first.
///
/// `AuthError::Db` renders as the bare string `"database error"` — deliberately,
/// because it is also what an API client sees and the DSN, the column names and
/// the constraint that fired are none of a client's business. In a fixture that
/// is the opposite of helpful: a test that dies with `the "crm-board" fixture
/// registers: database error` says only that something, somewhere, went wrong.
/// The cause is not lost, just hidden one level down, so unwrap the chain.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut parts = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    parts.join(": ")
}

/// Register an owner, their workspace and a live session.
///
/// `label` only shapes the email and the workspace name for readability in a
/// failure; uniqueness comes from [`unique_token`], not from the label, so two
/// callers passing the same label still get different slugs.
///
/// # A refused signup is retried here, and only here
///
/// Every registration writes an instance-level audit entry, and every one of
/// those queues on the single `audit_chain_head` row whose `chain_key` is the
/// nil uuid. When that queue is longer than the wait budget the product refuses
/// the signup — deliberately, fail-closed, `503` with a `Retry-After`. See
/// `crates/tp-db/src/repo/audit.rs` and `docs/self-host/scaling.md`.
///
/// Measured on a full-suite `--include-ignored` run against a live database, on
/// a 16-core box driven to load average ~77 by other work: two suites died in
/// this function with
///
/// ```text
/// the `msg-idem` fixture registers:
///   database error: timed out waiting for a database lock (SQLSTATE 55P03)
/// ```
///
/// Neither test was about registration. They wanted an account and could not get
/// one, so they reported a failure that belonged to the box.
///
/// **The retry below is in the fixture, not in the product.** The budget in
/// `repo::audit::append` is untouched, and *must* stay untouched: widening it is
/// the mistake this whole area keeps inviting, and at four turns it is already
/// at the ceiling the 30 s request timeout allows for a three-append request.
/// What a `Retry-After: 1` means is "ask again", and a real client would. So
/// does this.
///
/// Three rules keep that honest:
///
/// * only [`DbError::LockTimeout`] is retried. Any other failure panics on the
///   first attempt, exactly as before — an `EmailTaken` from a slug collision or
///   a `NoKeyring` from a misbuilt context must stay loud.
/// * the retry is announced on stderr every time it happens, so a suite that has
///   started leaning on it says so instead of quietly going green.
/// * a test whose *subject* is the refusal must not use this fixture.
///   `tests/audit_chain_concurrency.rs` registers through the router itself for
///   exactly that reason.
///
/// # Panics
///
/// If registration fails for any reason other than a chain-head timeout, or if
/// it times out on every attempt — naming the label so the failure is
/// attributable to a call site rather than to "some fixture", and unwrapping the
/// error's source chain so the panic says what actually went wrong.
pub(crate) async fn register_owner(ctx: &AppCtx, label: &str) -> Registered {
    /// Turns at the fixture level. Two retries against a queue that is 8.5 s
    /// deep per attempt is already a 25 s fixture; more would trade one kind of
    /// red suite for a slower one.
    const FIXTURE_ATTEMPTS: u32 = 3;

    let mut attempt = 1_u32;
    loop {
        let outcome = IdentityService::new(ctx.clone())
            .register(
                Registration {
                    // A fresh address and slug per attempt: the refused one may
                    // have committed nothing, but proving that is not this
                    // fixture's job.
                    email: unique_email(label),
                    password: FIXTURE_PASSWORD.to_owned(),
                    name: "Ana Rocha".to_owned(),
                    workspace_name: Some(unique_workspace_name(label)),
                    timezone: None,
                },
                &ClientInfo::default(),
            )
            .await;

        match outcome {
            Ok(registered) => return registered,
            Err(tp_app::services::identity::AuthError::Db(error))
                if error.is_lock_timeout() && attempt < FIXTURE_ATTEMPTS =>
            {
                eprintln!(
                    "note: the `{label}` fixture's signup was refused by the instance audit \
                     chain-head budget (attempt {attempt} of {FIXTURE_ATTEMPTS}); queueing \
                     again. This is the documented ceiling under load, not a defect — see \
                     docs/self-host/scaling.md."
                );
                attempt = attempt.saturating_add(1);
            }
            Err(error) => {
                panic!(
                    "the `{label}` fixture registers: {} (attempt {attempt} of \
                     {FIXTURE_ATTEMPTS})",
                    error_chain(&error)
                )
            }
        }
    }
}
