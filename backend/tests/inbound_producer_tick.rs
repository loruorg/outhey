//! The inbound producer: proof that `mailbox.sync` has both ends attached.
//!
//! # The defect this file guards
//!
//! The product could send and could not receive. `mailbox.sync` was enqueued in
//! exactly one place — `tp_app::services::imap::IdleSupervisor::dispatch` — and
//! handled in none, so those rows sat in `job` unclaimed. Worse, nothing in the
//! workspace constructs an `IdleSupervisor`, so `dispatch` was never called
//! either: the kind had no producer *and* no consumer. Everything downstream
//! was unreachable and silent — no reply reached the unified inbox, the DSN
//! gate saw no asynchronous bounce, ARF complaints arrived down the same dead
//! pipe, and reply classification, threading and the reply agent never ran.
//!
//! A registered handler is not a working feature, and a producer with no
//! handler is not one either. This file asserts the whole chain of custody:
//!
//! ```text
//!   scheduler_tick row (0184)
//!     -> `mailbox_sync` tick registered in cli::worker
//!       -> a `mailbox.sync` job carrying the IDLE path's own keys
//!         -> a `mailbox.sync` handler registered in src/jobs.rs
//! ```
//!
//! Each link is asserted against the artefact that actually carries it — the
//! migration file, the two wiring files' source — rather than against a
//! restatement of it, because a restatement is what drifts.
//!
//! Nothing here needs a database or an IMAP server.
//!
//! # What is still not proven
//!
//! **The end-to-end claim has no coverage anywhere.** That the sweep really
//! selects a due folder, really moves `next_sync_at`, and really produces a
//! `job` row needs PostgreSQL, and no test in this repository does it. Closing
//! it means running the scheduler against a seeded `mailbox_folder` row.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one. `the_end_to_end_claim_is_not_exercised_here_and_says_so` branched on
//! `OUTHEY_TEST_DATABASE_URL` and printed a notice on each branch without
//! asserting anything, so it passed unconditionally — and libtest captures the
//! output of passing tests, so neither notice was ever delivered. What the file
//! *does* check, from the outside, is that both halves of the wiring are
//! present: the handler is registered and the kind is in the declared-kinds
//! list.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

use std::path::PathBuf;

use tp_app::scheduler::mailbox_sync::{FOLDERS_PER_TICK, MailboxSyncTick, SYNCED_ROLES, sync_job};
use tp_app::scheduler::tick::{TickHandler as _, TickRegistry};
use tp_app::services::imap::{POLL_INTERVAL, SYNC_JOB_KIND, SyncPayload};
use tp_db::repo::mailbox::MailboxFolderId;
use tp_domain::ids::{MailboxId, WorkspaceId};

/// Read one of the wiring files as text, from the backend crate root.
fn source(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => panic!("{} must be readable: {error}", path.display()),
    }
}

// ── link 1: the tick has a row to become due from ───────────────────────────

#[test]
fn the_tick_name_is_seeded_so_the_scheduler_can_ever_select_it() {
    // A tick whose name has no `scheduler_tick` row is never due, and the
    // scheduler never says so because it never sees it at all.
    let seeded = source("migrations/0184_mailbox_sync_tick.sql");
    assert!(
        seeded.contains(&format!("('{}'", MailboxSyncTick.name())),
        "the handler answers to a name no migration seeds"
    );
    assert!(
        seeded.contains("on conflict (name) do nothing"),
        "a re-run must not fail and must not reset an operator's next_run_at"
    );
}

#[test]
fn the_seeded_interval_is_the_poll_interval_the_product_states_to_operators() {
    // `services::imap` reports POLL_INTERVAL on the connection test as the
    // non-IDLE polling cadence. Two different numbers would give "how soon does
    // a reply appear" two answers.
    let seeded = source("migrations/0184_mailbox_sync_tick.sql");
    let interval = POLL_INTERVAL.as_secs();
    assert!(
        seeded.contains(&format!(", {interval}, null)")),
        "the seeded interval must be POLL_INTERVAL ({interval}s)"
    );
}

// ── link 2: the tick is registered in the worker ────────────────────────────

#[test]
fn the_worker_registers_the_inbound_producer() {
    // `TickRegistry::register` only *logs* a duplicate, so registration is not
    // observable at runtime. `cli::worker`'s own tests assert the registry's
    // names in both directions; this asserts the call site exists at all.
    let worker = source("src/cli/worker.rs");
    assert!(
        worker.contains("tp_app::scheduler::mailbox_sync::tick()"),
        "nothing enqueues a mailbox.sync; the product cannot receive"
    );
    assert!(
        worker.contains("\"mailbox_sync\""),
        "the tick must be named in the worker's declared lists, or a rename is silent"
    );
}

#[test]
fn the_tick_registers_without_colliding_with_the_ticks_that_ship_today() {
    let mut registry = TickRegistry::with_queue_maintenance();
    registry
        .register(tp_app::scheduler::mailbox_sync::tick())
        .expect("mailbox_sync is not one of the queue-maintenance names");
    assert!(registry.names().contains(&"mailbox_sync"));
}

// ── link 3: the job it produces is the job the IDLE path produces ───────────

#[test]
fn the_tick_and_the_idle_watcher_queue_the_same_job() {
    // This is what keeps the tick a *floor under* IDLE rather than a second
    // mechanism beside it. `IdleSupervisor::dispatch` builds
    // `mailbox:<mailbox>` / `mailbox.sync:<folder>`; a divergence means one
    // IMAP folder fetched twice at once, racing on the UID cursor.
    let workspace = WorkspaceId::new();
    let mailbox = MailboxId::new();
    let folder = MailboxFolderId::new();
    let job = sync_job(workspace, mailbox, folder, chrono::Utc::now());

    assert_eq!(job.kind, SYNC_JOB_KIND);
    assert_eq!(job.workspace_id, Some(workspace));
    assert_eq!(job.lock_key, Some(format!("mailbox:{mailbox}")));
    assert_eq!(job.dedupe_key, Some(format!("mailbox.sync:{folder}")));

    // And the literal forms `services/imap.rs` writes, so a rename on either
    // side fails here rather than silently doubling the fetch.
    let service = source("crates/tp-app/src/services/imap.rs");
    assert!(
        service.contains("format!(\"mailbox:{}\", watched.mailbox_id)"),
        "the IDLE path's lock key changed; this tick would no longer serialise against it"
    );
    assert!(
        service.contains("format!(\"mailbox.sync:{}\", watched.folder_id)"),
        "the IDLE path's dedupe key changed; the two producers would stop collapsing"
    );
}

#[test]
fn what_the_tick_queues_is_what_the_handler_reads_back() {
    let mailbox = MailboxId::new();
    let folder = MailboxFolderId::new();
    let job = sync_job(WorkspaceId::new(), mailbox, folder, chrono::Utc::now());
    let parsed: SyncPayload =
        serde_json::from_value(job.payload.clone()).expect("the handler's own payload type");
    assert_eq!(parsed.mailbox_id, mailbox);
    assert_eq!(parsed.folder_id, folder.as_uuid());
    assert_eq!(
        job.payload.as_object().map(serde_json::Map::len),
        Some(2),
        "a payload is a snapshot and a snapshot goes stale"
    );
}

#[test]
fn only_folders_a_message_can_arrive_in_are_polled() {
    // A reply filed as spam is still a reply; every other role is our own
    // outbound copy or a folder no recipient writes to.
    assert_eq!(SYNCED_ROLES, ["inbox", "junk"]);
}

#[test]
fn the_sweep_is_bounded_so_one_tick_cannot_queue_an_unbounded_batch() {
    const { assert!(FOLDERS_PER_TICK > 0 && FOLDERS_PER_TICK <= 10_000) };
}

// ── link 4: the handler is registered, and admitted in the declared list ─────

#[test]
fn the_binary_registers_a_handler_for_the_kind_the_tick_produces() {
    // The exact-name guard in `src/jobs.rs` is bidirectional and its own tests
    // fail if either half is missing. This asserts the pair from outside, which
    // is the view a reviewer has: a kind enqueued with no handler is rows in
    // `job` that nothing ever claims, with no error anywhere.
    let wiring = source("src/jobs.rs");
    assert!(
        wiring.contains("mailbox_sync::register(&mut registry)"),
        "the mailbox.sync handler is not registered"
    );
    assert!(
        wiring.contains(&format!("\"{SYNC_JOB_KIND}\"")),
        "`{SYNC_JOB_KIND}` is not in the declared-kinds list"
    );
}
