//! The three rules that decide whether `mailbox.sync` is safe against a real
//! mailbox.
//!
//! `tp_app::jobs::mailbox_sync` is the job that fetches mail. Before it existed
//! `services::imap` enqueued `mailbox.sync` and **nothing claimed it**, so no
//! reply ever reached the inbox, the DSN gate had nothing to gate, and ARF
//! reports arrived down the same dead pipe. The handler closes that gap; these
//! tests hold the three properties that make running it against somebody's real
//! mailbox defensible:
//!
//! 1. **`UIDVALIDITY` is never trusted.** A changed epoch makes every stored
//!    UID meaningless, and resuming from the watermark would skip real mail with
//!    no error anywhere. The planner must route a changed epoch to
//!    revalidation, and the page must restart at the bottom of the new one.
//! 2. **Work per run is bounded.** Fifty thousand unread messages must be a
//!    sequence of finishable jobs, not one job that exceeds its lease forever.
//! 3. **The watermark never passes a message that was not enqueued.** Expressed
//!    here as: only a *closed* page (one whose upper bound the server gave us)
//!    licenses jumping the cursor to the end of the window.
//!
//! # What is not proven here
//!
//! **Nothing in this file has talked to an IMAP server or to Postgres.** No
//! such server is reachable in this environment (SPEC.md §6). Everything below
//! exercises the pure planning and payload code — which is precisely where the
//! silent-data-loss decisions live — and the network and database halves remain
//! unverified by this suite.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: a wrong assumption should abort the test loudly rather \
              than be handled"
)]

use tp_app::jobs::mailbox_sync::{self, MAX_MESSAGES_PER_RUN, Page, more_after, page_for};
use tp_app::services::imap::SYNC_JOB_KIND;
use tp_mail::imap::fetch::{self, FetchPlan, SyncCursor};

fn cursor(uid_validity: u32, last_seen_uid: u32) -> SyncCursor {
    SyncCursor {
        uid_validity,
        last_seen_uid,
    }
}

// ── The name that joins the two halves of the queue ─────────────────────────

#[test]
fn the_handler_claims_exactly_the_kind_the_producer_enqueues() {
    // This is the defect the module exists to close, and it is a *name*
    // failure: a producer and a consumer that disagree by one character produce
    // no error at all — rows simply pile up in `job` and nothing claims them.
    assert_eq!(mailbox_sync::KIND, SYNC_JOB_KIND);
    assert_eq!(mailbox_sync::KIND, "mailbox.sync");
}

#[test]
fn the_handler_is_registrable_under_that_kind() {
    let mut registry = tp_app::jobs::JobRegistry::new();
    mailbox_sync::register(&mut registry).expect("a fresh registry accepts the handler");
    assert!(
        registry.kinds().contains(&SYNC_JOB_KIND),
        "registering must make the kind claimable; registered: {:?}",
        registry.kinds()
    );
    // Registration is not the whole story: `src/jobs.rs` must also *declare*
    // the kind, and its guard checks both directions. That assertion lives
    // there because that file owns the list.
}

// ── 1. UIDVALIDITY ──────────────────────────────────────────────────────────

#[test]
fn a_changed_uidvalidity_is_revalidated_and_never_treated_as_an_increment() {
    // The silent-loss case. If a changed epoch ever planned `Incremental`, the
    // run would resume from a watermark that means nothing in the new epoch and
    // skip everything below it without a word to anybody.
    let plan = fetch::plan(cursor(42, 40_000), Some(43), Some(40_100));
    assert!(plan.needs_revalidation());
    assert!(!matches!(plan, FetchPlan::Incremental { .. }));
}

#[test]
fn revalidation_restarts_at_the_bottom_of_the_new_epoch() {
    let plan = FetchPlan::Revalidate {
        uid_validity: 43,
        range: "1:*".to_owned(),
    };
    let page = page_for(
        &plan,
        cursor(42, 40_000),
        Some(40_100),
        MAX_MESSAGES_PER_RUN,
    )
    .expect("a re-map has work");
    assert_eq!(
        page.first, 1,
        "every UID we held belongs to the old epoch, so the new one is read from the bottom"
    );
    assert_eq!(page.last, Some(200), "and still one bounded page at a time");
}

#[test]
fn a_server_that_reports_no_uidvalidity_never_pretends_to_be_incremental() {
    // No UIDVALIDITY means no meaningful UIDs at all. Treating a stored cursor
    // as valid here would be trusting a number the server did not stand behind.
    let plan = fetch::plan(cursor(42, 100), None, Some(105));
    assert!(matches!(plan, FetchPlan::Initial { .. }));
}

// ── 2. Bounded work ─────────────────────────────────────────────────────────

#[test]
fn fifty_thousand_unread_messages_are_not_fetched_in_one_job() {
    let plan = FetchPlan::Incremental {
        range: "1:*".to_owned(),
    };
    let page =
        page_for(&plan, cursor(42, 0), Some(50_001), MAX_MESSAGES_PER_RUN).expect("there is work");
    let width = page.last.expect("UIDNEXT was reported") - page.first + 1;
    assert_eq!(width, MAX_MESSAGES_PER_RUN);
    assert_eq!(page.range(), "1:200");
    assert!(
        !page.range().ends_with(":*"),
        "a closed range bounds the transfer; an open one bounds only what we keep"
    );
}

#[test]
fn a_page_that_leaves_work_behind_says_so() {
    // "Leave the rest" is only safe if something comes back for the rest. The
    // handler enqueues its own continuation on this signal.
    let page = Page {
        first: 1,
        last: Some(200),
    };
    assert!(more_after(page, Some(50_001), false));

    let last_page = Page {
        first: 49_801,
        last: Some(50_000),
    };
    assert!(!more_after(last_page, Some(50_001), false));
}

#[test]
fn the_page_size_is_a_real_bound() {
    const {
        assert!(MAX_MESSAGES_PER_RUN > 0);
    }
    const {
        // A page big enough to blow the lease is not a page.
        assert!(MAX_MESSAGES_PER_RUN <= 1_000);
    }
}

// ── 3. The watermark ────────────────────────────────────────────────────────

#[test]
fn only_a_closed_page_licenses_jumping_the_cursor_to_the_end_of_the_window() {
    // A closed window proves there is no UID in `first..=last` we did not look
    // at, so the cursor may pass a gap of UIDs that do not exist. An open
    // window proves nothing beyond the messages that actually came back, and
    // the handler only advances to the highest UID it really enqueued.
    let closed = page_for(
        &FetchPlan::Incremental {
            range: "101:*".to_owned(),
        },
        cursor(42, 100),
        Some(105),
        MAX_MESSAGES_PER_RUN,
    )
    .expect("there is work");
    assert!(closed.is_closed());
    assert_eq!(
        closed.last,
        Some(104),
        "UIDNEXT is one past the highest UID"
    );

    let open = page_for(
        &FetchPlan::Incremental {
            range: "101:*".to_owned(),
        },
        cursor(42, 100),
        None,
        MAX_MESSAGES_PER_RUN,
    )
    .expect("there is work");
    assert!(!open.is_closed());
    assert_eq!(open.range(), "101:*");
}

#[test]
fn an_open_page_still_schedules_its_own_continuation_when_it_was_truncated() {
    let open = Page {
        first: 101,
        last: None,
    };
    assert!(more_after(open, None, true));
    assert!(!more_after(open, None, false));
}

#[test]
fn an_up_to_date_folder_reads_nothing_at_all() {
    let plan = fetch::plan(cursor(42, 100), Some(42), Some(101));
    assert_eq!(plan, FetchPlan::UpToDate);
    assert_eq!(
        page_for(&plan, cursor(42, 100), Some(101), MAX_MESSAGES_PER_RUN),
        None
    );
}

#[test]
fn a_page_never_ends_before_it_starts() {
    // A server answering a degenerate UIDNEXT must not make us send `105:104`,
    // which some servers reject and others answer with the whole folder.
    let page = page_for(
        &FetchPlan::Incremental {
            range: "105:*".to_owned(),
        },
        cursor(42, 104),
        Some(1),
        MAX_MESSAGES_PER_RUN,
    )
    .expect("there is work");
    assert!(page.last.expect("closed") >= page.first);
}

#[test]
fn a_first_sync_takes_the_recent_tail_rather_than_the_whole_mailbox() {
    // A new mailbox with 80 000 messages is not 80 000 replies to our
    // campaigns, and the initial import must not take a day before the product
    // does anything useful.
    let plan = fetch::plan(SyncCursor::empty(), Some(42), Some(80_000));
    let page = page_for(
        &plan,
        SyncCursor::empty(),
        Some(80_000),
        MAX_MESSAGES_PER_RUN,
    )
    .expect("there is work");
    assert_eq!(page.first, 79_500);
    assert_eq!(page.last, Some(79_699));
}
