//! Thread reconstruction, end to end over the decision layer.
//!
//! These are scenario tests: an inbound message arrives with a particular set
//! of headers and a particular history, and the question is what the inbox
//! decides about it. They exercise the pure half of the pipeline — the half
//! that decides *which conversation this belongs to* — with no database, so
//! they run in milliseconds and can be read as a specification of the ladder.
//!
//! The property every one of them protects: **inbound mail is never dropped.**
//! Every path through the ladder ends in a thread. The only question is whether
//! that thread is attached to a lead or is visible in the unmatched rail with
//! its evidence.
//!
//! A test needing a live database gates on `OUTHEY_TEST_DATABASE_URL` and
//! skips cleanly when it is unset; see [`unmatched_inbound_survives_a_restart`].

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use chrono::{DateTime, NaiveDate, Utc};
use tp_app::services::inbox::{
    AutoReplyTier, InboundMessage, InboxPolicy, LadderInput, LadderOutcome, match_ladder,
    next_business_day, normalise_subject, parse_return_date, quoted_sha256, score_auto_reply,
    split_quoted,
};
use tp_db::repo::message::{AddressCandidate, ThreadMatch};
use tp_db::repo::thread::{MatchConfidence, MatchMethod};
use tp_domain::ids::{CampaignId, LeadId, MailboxId, ThreadId};

/// A fixed instant. Nothing in this file calls `Utc::now()`; the clock is an
/// input, which is what makes a scheduling test reproducible in December.
fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("a valid RFC 3339 instant")
        .with_timezone(&Utc)
}

fn reply(subject: &str, body: &str) -> InboundMessage {
    InboundMessage {
        from_email: "jo@target.example".to_owned(),
        subject: Some(subject.to_owned()),
        text_body: Some(body.to_owned()),
        mailbox_id: Some(MailboxId::new()),
        received_at: Some(at("2026-03-02T09:15:00Z")),
        ..InboundMessage::default()
    }
}

#[test]
fn a_reply_carrying_our_own_message_id_lands_on_its_thread() {
    // The strongest rung, and the common case: the prospect's client kept the
    // In-Reply-To we minted.
    let thread = ThreadId::new();
    let input = LadderInput {
        mime: Some(ThreadMatch {
            thread_id: thread,
            signals: 1,
        }),
        mime_was_in_reply_to: true,
        ..LadderInput::default()
    };
    let outcome = match_ladder(&InboxPolicy::default(), &input, at("2026-03-02T09:15:00Z"));
    assert_eq!(
        outcome,
        LadderOutcome::Attach {
            thread_id: thread,
            method: MatchMethod::InReplyTo,
            confidence: MatchConfidence::High,
            signals: 1,
        }
    );
}

#[test]
fn a_provider_conversation_id_is_trusted_less_than_our_own_identifier() {
    // Both rungs hit and point at different threads. Ours wins, and the reason
    // is recorded on the thread so the choice is auditable later.
    let ours = ThreadId::new();
    let theirs = ThreadId::new();
    let input = LadderInput {
        mime: Some(ThreadMatch {
            thread_id: ours,
            signals: 2,
        }),
        provider_thread: Some(theirs),
        ..LadderInput::default()
    };
    match match_ladder(&InboxPolicy::default(), &input, at("2026-03-02T09:15:00Z")) {
        LadderOutcome::Attach {
            thread_id,
            confidence,
            ..
        } => {
            assert_eq!(thread_id, ours);
            assert_eq!(confidence, MatchConfidence::High);
        }
        other => panic!("expected our own identifier to win, got {other:?}"),
    }
}

#[test]
fn a_client_that_dropped_the_references_chain_still_threads_on_the_quoted_body() {
    let thread = ThreadId::new();
    let input = LadderInput {
        quoted: Some(thread),
        ..LadderInput::default()
    };
    match match_ladder(&InboxPolicy::default(), &input, at("2026-03-02T09:15:00Z")) {
        LadderOutcome::Attach {
            thread_id,
            method,
            confidence,
            ..
        } => {
            assert_eq!(thread_id, thread);
            assert_eq!(method, MatchMethod::QuotedBody);
            assert_eq!(confidence, MatchConfidence::Medium);
        }
        other => panic!("expected a quoted-body match, got {other:?}"),
    }
}

#[test]
fn an_old_address_only_guess_becomes_a_visible_unmatched_thread_with_its_evidence() {
    // The failure this prevents: silently attaching a stranger's reply to a
    // campaign, which corrupts that campaign's reply rate and is very hard to
    // notice afterwards. The cost of the alternative is one click.
    let lead = LeadId::new();
    let campaign = CampaignId::new();
    let input = LadderInput {
        address_candidates: vec![AddressCandidate {
            thread_id: None,
            lead_id: Some(lead),
            campaign_id: Some(campaign),
            mailbox_id: None,
            occurred_at: at("2026-01-02T09:00:00Z"),
            subject_normalised: Some("quick question".to_owned()),
        }],
        ..LadderInput::default()
    };
    match match_ladder(&InboxPolicy::default(), &input, at("2026-03-20T09:15:00Z")) {
        LadderOutcome::Unmatched { candidates, .. } => {
            let first = candidates.first().expect("the guess is still offered");
            assert_eq!(first.lead_id, lead);
            assert_eq!(first.campaign_id, Some(campaign));
            assert_eq!(first.signal, "address");
            assert!(first.evidence.get("outbound_at").is_some());
        }
        other => panic!("a 77-day-old guess must not auto-attach, got {other:?}"),
    }
}

#[test]
fn inbound_with_no_signal_at_all_still_produces_a_thread() {
    // The property the whole module exists to guarantee.
    let outcome = match_ladder(
        &InboxPolicy::default(),
        &LadderInput::default(),
        at("2026-03-02T09:15:00Z"),
    );
    assert!(matches!(outcome, LadderOutcome::Unmatched { .. }));
}

#[test]
fn a_reply_to_a_message_we_sent_this_morning_attaches_to_its_lead() {
    let lead = LeadId::new();
    let input = LadderInput {
        address_candidates: vec![AddressCandidate {
            thread_id: None,
            lead_id: Some(lead),
            campaign_id: None,
            mailbox_id: Some(MailboxId::new()),
            occurred_at: at("2026-03-02T08:00:00Z"),
            subject_normalised: Some("quick question".to_owned()),
        }],
        ..LadderInput::default()
    };
    match match_ladder(&InboxPolicy::default(), &input, at("2026-03-02T09:15:00Z")) {
        LadderOutcome::NewForLead {
            lead_id,
            method,
            score,
            ..
        } => {
            assert_eq!(lead_id, lead);
            assert_eq!(method, MatchMethod::Address);
            assert!(score >= InboxPolicy::default().auto_attach_score);
        }
        other => panic!("expected an attach to the lead, got {other:?}"),
    }
}

#[test]
fn the_auto_attach_threshold_is_a_setting_and_moving_it_changes_the_answer() {
    // Every policy number in this product is a default rather than a finding.
    // This asserts that the code actually reads the setting rather than a
    // constant that happens to agree with it.
    let candidate = AddressCandidate {
        thread_id: None,
        lead_id: Some(LeadId::new()),
        campaign_id: None,
        mailbox_id: None,
        occurred_at: at("2026-02-01T09:00:00Z"),
        subject_normalised: None,
    };
    let input = LadderInput {
        address_candidates: vec![candidate],
        ..LadderInput::default()
    };
    let received = at("2026-03-02T09:15:00Z");

    let strict = InboxPolicy::default();
    assert!(matches!(
        match_ladder(&strict, &input, received),
        LadderOutcome::Unmatched { .. }
    ));

    let permissive = InboxPolicy {
        auto_attach_score: 0.30,
        ..InboxPolicy::default()
    };
    assert!(matches!(
        match_ladder(&permissive, &input, received),
        LadderOutcome::NewForLead { .. }
    ));
}

#[test]
fn subject_normalisation_survives_a_five_hop_multilingual_thread() {
    assert_eq!(
        normalise_subject("AW: RE: Re[3]: FWD: Re: quick question about your outbound"),
        "quick question about your outbound"
    );
}

#[test]
fn the_quoted_region_hashes_identically_across_two_clients() {
    // Outlook and Gmail re-prefix and re-wrap the history they quote. The hash
    // is over the normalised text, so both produce the same value — which is
    // what makes the fourth rung work at all.
    let outlook = "> Hi Jo, I wondered whether the outbound team has looked at reply routing.\n\
                   > It usually costs an afternoon a week.";
    let gmail = ">> hi jo, i wondered whether the outbound team has looked at reply routing.\n\
                 >>    it usually costs an afternoon a week.";
    assert_eq!(quoted_sha256(outlook), quoted_sha256(gmail));
    assert!(quoted_sha256(outlook).is_some());
}

#[test]
fn a_reply_is_split_from_its_history_before_anything_reads_it() {
    let (written, quoted) = split_quoted(
        "Yes — happy to talk.\n\n\
         On Mon, 2 Mar 2026 at 09:00, Ana Rocha <ana@acme.example> wrote:\n\
         > Would Thursday suit?\n\
         > Ana",
    );
    assert_eq!(written, "Yes — happy to talk.");
    assert!(quoted.contains("Would Thursday suit?"));
}

#[test]
fn an_out_of_office_reschedules_the_lead_rather_than_burning_it() {
    // The whole point of the auto-responder path: an absence message is not a
    // reply, does not stop the sequence, and does not mark the lead as replied.
    let policy = InboxPolicy::default();
    let mut message = reply(
        "Automatic reply: Out of office",
        "I am away until 16 March and will reply when I return.",
    );
    message.auto_submitted = Some("auto-replied".to_owned());
    message.return_path = Some("<>".to_owned());

    let verdict = score_auto_reply(&policy, &message, Some(8));
    assert_eq!(verdict.tier, Some(AutoReplyTier::Certain));

    let today = NaiveDate::from_ymd_opt(2026, 3, 2).expect("a valid date");
    let (return_on, _) = parse_return_date(message.text_body.as_deref().unwrap_or_default(), today)
        .expect("the return date is stated in the body");
    assert_eq!(
        return_on,
        NaiveDate::from_ymd_opt(2026, 3, 16).expect("a valid date")
    );

    // 2026-03-16 is a Monday, so the resume day is the 17th: return date plus
    // one business day.
    let resume = next_business_day(return_on.succ_opt().expect("a valid date"));
    assert_eq!(
        resume,
        NaiveDate::from_ymd_opt(2026, 3, 17).expect("a valid date")
    );
}

#[test]
fn a_human_reply_that_mentions_being_out_of_office_is_not_an_auto_reply() {
    // The expensive false positive: pausing a real prospect's sequence and
    // routing their reply past `Needs you` because they used the phrase.
    let policy = InboxPolicy::default();
    let message = reply(
        "Re: quick question",
        "Sorry for the delay — I was out of office last week. Happy to talk.",
    );
    let verdict = score_auto_reply(&policy, &message, None);
    assert!(
        !verdict.is_auto_reply(),
        "scored {} on body text alone",
        verdict.score
    );
}

/// The database-backed half of reconstruction.
///
/// Skips cleanly when `OUTHEY_TEST_DATABASE_URL` is unset, which is the
/// normal case in CI for this package and on a developer machine with no
/// Postgres running. It is a placeholder for the round trip that needs real
/// rows: store an inbound message, restart, and find the unmatched thread and
/// its candidates still there.
#[test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
fn unmatched_inbound_survives_a_restart() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );
    // The round trip itself needs the migration runner and a scoped pool, which
    // the harness in `tests/fixtures` owns. Until that harness exposes a
    // per-test database, this asserts only that the gate is honoured — an
    // honest placeholder rather than a test that silently passes.
}
