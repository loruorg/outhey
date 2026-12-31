//! Tying an asynchronous bounce back to the send that caused it.
//!
//! A bounce arrives minutes or days after the send, in a different mailbox,
//! from a machine that has never heard of our campaign. Everything the gate
//! does downstream — the row, the suppression, the rate a protection rule reads
//! — depends on naming the right send, and naming the *wrong* one puts another
//! operator's campaign in front of the person deciding whether to pause.
//!
//! So the ladder in [`tp_app::jobs::reply_ingest::bounce_dsn`] is the same one
//! `complaint_ingest` walks, with the same discipline: a rung is taken only when
//! it is unambiguous, and ambiguity falls through to the next rung rather than
//! naming a guess.
//!
//! 1. **VERP** — the DSN came back to `bounces+<token>@…`, our own tagged
//!    return path. Exact.
//! 2. **`Message-ID`** — the report quoted our headers back. `begin_sending`
//!    appends the id to `scheduled_send.message_ids` before the first socket
//!    write precisely so this rung can exist.
//! 3. **Recipient window** — exactly one attempt to that address recently.
//! 4. **Unmatched** — recorded as such, never guessed.
//!
//! This file tests the *inputs* to that ladder, which are pure: which tokens
//! are offered, in which order, and which addresses are excluded from the
//! recipient search.
//!
//! # What is still not proven
//!
//! **Rungs one to three have no coverage anywhere.** They are database lookups,
//! and no test in this repository executes them: not the `verp` token lookup,
//! not the `Message-ID` lookup, not the recipient-window search, and not the
//! `bounce` row or the suppression link that follow from them.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one. `the_lookups_themselves_need_a_database` branched on the DSN and
//! printed a notice either way — "skipped: …" when unset, "set, but the
//! correlation rungs have no database coverage in this file yet" when set. It
//! asserted nothing on either branch, so it passed unconditionally, and libtest
//! captures the output of passing tests, so neither notice was ever delivered.
//! Its own header then described it as "a database test" that "asserted" the
//! rungs, which is how a gap gets recorded as coverage. Closing this means
//! writing the three lookups against a real schema; until someone does, the
//! honest place to say so is here, where it is read and reviewed.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: a wrong assumption should abort the test loudly rather \
              than be handled"
)]

use tp_app::jobs::reply_ingest::bounce_dsn::{
    RECIPIENT_WINDOW_DAYS, SOURCE_DSN, SOURCE_HEURISTIC, message_id_candidates, our_addresses,
    verp_candidates,
};
use tp_app::services::inbox::InboundMessage;
use tp_domain::bounce::dsn::{HeuristicBounce, heuristic_parse};
use tp_domain::validate::email_addr::EmailAddress;

/// A DSN as it arrives: `To:` is our tagged return path, `From:` is somebody
/// else's daemon.
fn arriving(to: &[&str]) -> InboundMessage {
    InboundMessage {
        from_email: "mailer-daemon@mx.example.net".to_owned(),
        to_emails: to.iter().map(|address| (*address).to_owned()).collect(),
        return_path: Some("<>".to_owned()),
        ..InboundMessage::default()
    }
}

// ── Rung one: VERP ──────────────────────────────────────────────────────────

#[test]
fn the_verp_token_is_read_off_the_address_the_dsn_was_delivered_to() {
    // The direction is the whole subtlety. A DSN comes back *to* the envelope
    // sender we chose, so our tag is on the recipient side of this message.
    // Reading it off `From:` would read the remote daemon's address and match
    // nothing, forever, silently.
    let message = arriving(&["bounces+c1s2@acme.com"]);
    assert_eq!(verp_candidates(&message), vec!["c1s2".to_owned()]);
}

#[test]
fn an_untagged_return_path_offers_no_token_rather_than_an_empty_one() {
    // An empty token would be a lookup that matches whatever row happens to
    // have an empty tag. No token is a rung that does not fire.
    let message = arriving(&["bounces@acme.com"]);
    assert!(verp_candidates(&message).is_empty());
}

#[test]
fn a_dsn_delivered_through_an_alias_is_read_from_delivered_to() {
    // A mailbox that receives via an alias sees `team@acme.com` in `To:` and
    // the address we actually chose only in `Delivered-To`. Without this the
    // exact rung is lost on every aliased mailbox and everything falls to the
    // ambiguous recipient window.
    let mut message = arriving(&["team@acme.com"]);
    message.headers.insert(
        "Delivered-To".to_owned(),
        "bounces+c9s1@acme.com".to_owned(),
    );
    assert_eq!(verp_candidates(&message), vec!["c9s1".to_owned()]);
}

#[test]
fn the_same_token_seen_twice_is_offered_once() {
    let mut message = arriving(&["bounces+c1s2@acme.com"]);
    message.headers.insert(
        "X-Original-To".to_owned(),
        "bounces+c1s2@acme.com".to_owned(),
    );
    assert_eq!(verp_candidates(&message), vec!["c1s2".to_owned()]);
}

// ── Rung two: Message-ID ────────────────────────────────────────────────────

#[test]
fn the_quoted_header_block_outranks_anything_scraped_out_of_prose() {
    // Both can be present and they can disagree. The header block is our own
    // id returned verbatim; the prose id was found by a regex in text a remote
    // server wrote. Order is the whole assertion.
    let quoted = "From: Amy <amy@acme.com>\r\nMessage-ID: <step1-abc@acme.com>\r\n";
    let recovered = HeuristicBounce {
        original_message_id: Some("<scraped@elsewhere.test>".to_owned()),
        ..HeuristicBounce::default()
    };
    assert_eq!(
        message_id_candidates(Some(quoted), Some(&recovered)),
        vec![
            "step1-abc@acme.com".to_owned(),
            "scraped@elsewhere.test".to_owned(),
        ],
    );
}

#[test]
fn a_report_that_quotes_nothing_offers_no_message_id() {
    assert!(message_id_candidates(None, None).is_empty());
    assert!(message_id_candidates(Some("Subject: no id here\r\n"), None).is_empty());
}

#[test]
fn the_recipient_address_is_not_mistaken_for_the_original_message_id() {
    // `<dana@example.net>` is a valid `msg-id` production *and* the angle-addr
    // form every bounce quotes the recipient in. Taking it as a message id
    // would make rung two look up an address and match nothing.
    let text = "\
<dana@example.net>: host mx.example.net said: 550 5.1.1 User unknown
Original message id: <step7-xyz@acme.com>
";
    let found = heuristic_parse(text, &[]);
    assert_eq!(
        found.recipient.as_ref().map(EmailAddress::as_str),
        Some("dana@example.net")
    );
    assert_eq!(
        message_id_candidates(None, Some(&found)),
        vec!["step7-xyz@acme.com".to_owned()],
    );
}

// ── Rung three's input: whose address is whose ──────────────────────────────

#[test]
fn our_own_addresses_are_excluded_from_the_recipient_search() {
    // The failure mode of every naive address regex: a bounce quotes our
    // return path more often than it quotes the prospect, so the recipient
    // search finds *us*, and a hard bounce then suppresses our own mailbox.
    let mut message = arriving(&["bounces+c1s2@acme.com"]);
    message
        .headers
        .insert("Delivered-To".to_owned(), "relay@acme.com".to_owned());
    let ours = our_addresses(&message);

    let keys: Vec<String> = ours.iter().map(EmailAddress::comparison_key).collect();
    assert!(keys.iter().any(|key| key.contains("bounces+c1s2@acme.com")));
    assert!(keys.iter().any(|key| key.contains("relay@acme.com")));

    let text = "\
The original message was received from bounces+c1s2@acme.com
    <gone@example.org>: 550 5.1.1 Recipient address rejected: User unknown
";
    let found = heuristic_parse(text, &ours);
    assert_eq!(
        found.recipient.as_ref().map(EmailAddress::as_str),
        Some("gone@example.org"),
        "the recipient search found one of our own addresses",
    );
}

#[test]
fn a_null_return_path_contributes_no_address() {
    // `<>` is meaningful and is not an address. Parsing it as one would put an
    // empty entry in the exclusion list.
    let message = arriving(&["bounces+c1s2@acme.com"]);
    let ours = our_addresses(&message);
    assert!(ours.iter().all(|address| !address.as_str().is_empty()));
    assert_eq!(ours.len(), 1);
}

#[test]
fn the_recipient_window_is_bounded_and_covers_a_real_giving_up_time() {
    // RFC 5321 §4.5.4.1 tells an MTA to give up after four or five days, so a
    // final DSN legitimately arrives that late. Too short and the last rung
    // never fires; too long and an old campaign gets blamed for a new bounce.
    const { assert!(RECIPIENT_WINDOW_DAYS >= 5) };
    const { assert!(RECIPIENT_WINDOW_DAYS <= 30) };
}

// ── The vocabulary written to the row ───────────────────────────────────────

#[test]
fn the_two_sources_are_distinguishable_in_the_row() {
    // An operator asking "how many of these did we actually read, and how many
    // did we infer?" is asking a question about `bounce.source`. One value for
    // both answers makes that question unanswerable.
    assert_ne!(SOURCE_DSN, SOURCE_HEURISTIC);
    assert_eq!(SOURCE_DSN, "dsn");
    assert_eq!(SOURCE_HEURISTIC, "heuristic");
}
