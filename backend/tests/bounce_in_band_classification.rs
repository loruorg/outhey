//! The refusals the sending conversation itself carried, and the one it does
//! not.
//!
//! A `5xx` at `RCPT TO` is a bounce that is **known at send time**: the
//! receiver refused the recipient inside the conversation, so no DSN will ever
//! arrive for it. If the send path does not write that row, nothing does — the
//! bounce rate stays structurally zero and the auto-pause it exists to trigger
//! can never fire.
//!
//! `tp_app::jobs::send_email::send::in_band_refusals` is the function that
//! decides which recipients of one conversation earned a `bounce` row. These
//! tests pin the two halves of that decision:
//!
//! 1. **What it records** — the class, the code, the enhanced status and its
//!    registry meaning, and the attribution to the send's own lead. None of it
//!    is this module's judgement: the class comes from
//!    `tp_domain::smtp::classify` by way of `tp_db::repo::bounce::schema_class`,
//!    and these tests assert that equality rather than restating the mapping.
//!
//! 2. **What it refuses to record** — and above all the case the whole send
//!    module is arranged around: a conversation that went quiet **after** the
//!    body, with no reply code. The message may be sitting in a queue at the
//!    far end. Calling that a bounce would move a campaign's bounce rate over a
//!    dropped TCP connection and suppress a prospect who is perfectly
//!    reachable. That outcome is `mark_indeterminate`'s and this path leaves it
//!    alone.
//!
//! No database is needed for any of this: `in_band_refusals` is a pure function
//! over the `SendOutcome` the transport returned.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::jobs::send_email::send::{InBandRefusal, in_band_refusals};
use tp_db::repo::bounce::{CORRELATION_IN_BAND, SOURCE_SMTP_REPLY, schema_class};
use tp_domain::smtp::classify::{Stage, Verdict, classify};
use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};
use tp_mail::smtp::{RejectedRecipient, SendOutcome};

const LEAD: &str = "dana@prospect.test";

/// The classifier's own verdict for a reply, produced the way the transport
/// produces it — never hand-written, so a test can never assert a class the
/// classifier would not have reached.
fn verdict_for(code: u16, text: &str, stage: Stage) -> Verdict {
    classify(
        ReplyCode::new(code),
        EnhancedStatus::find_in(text),
        text,
        stage,
    )
}

fn rejected(address: &str, code: Option<u16>, text: &str) -> RejectedRecipient {
    RejectedRecipient {
        address: address.to_owned(),
        code,
        enhanced: EnhancedStatus::find_in(text),
        message: text.to_owned(),
        verdict: verdict_for(code.unwrap_or(550), text, Stage::RcptTo),
    }
}

/// A conversation that ended in a refusal the receiver spelled out.
fn refusal_outcome(
    stage: Stage,
    code: Option<u16>,
    text: &str,
    rejected: Vec<RejectedRecipient>,
) -> SendOutcome {
    SendOutcome {
        accepted: false,
        code,
        enhanced: EnhancedStatus::find_in(text),
        message: text.to_owned(),
        stage,
        verdict: code.map(|code| verdict_for(code, text, stage)),
        accepted_recipients: Vec::new(),
        rejected,
    }
}

fn only(refusals: &[InBandRefusal]) -> &InBandRefusal {
    assert_eq!(
        refusals.len(),
        1,
        "expected exactly one refusal: {refusals:?}"
    );
    &refusals[0]
}

// ═════════════════════════════════════════════════════════════════════════════
// The line this path does not cross
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn a_conversation_that_went_quiet_after_the_body_records_nothing() {
    // The single most important case in the send module. `Stage::Data` with no
    // reply code is a socket that died while we waited for the answer to the
    // terminating dot. The message may have been queued at the far end.
    let outcome = refusal_outcome(Stage::Data, None, "", Vec::new());
    assert!(
        in_band_refusals(&outcome, LEAD).is_empty(),
        "a dropped connection after the body is not a bounce; recording it would pause a \
         campaign over a network blip and suppress a reachable prospect"
    );
}

#[test]
fn a_post_dot_silence_records_nothing_even_when_recipients_were_named() {
    // The stronger form: the receiver may have refused an address earlier in
    // the same conversation and *then* gone quiet after the body. The silence
    // still governs — we do not know what happened to the message, and the
    // send is indeterminate as a whole.
    let outcome = refusal_outcome(
        Stage::Data,
        None,
        "",
        vec![rejected(
            LEAD,
            Some(550),
            "5.1.1 <dana@prospect.test> user unknown",
        )],
    );
    assert!(
        in_band_refusals(&outcome, LEAD).is_empty(),
        "the post-dot silence is `mark_indeterminate`'s and nothing is recorded from it"
    );
}

#[test]
fn a_refusal_after_the_dot_with_a_code_is_definite_and_is_recorded() {
    // The mirror of the case above, and the reason the discriminator is the
    // *code* and not the stage: the server read the whole message and said no.
    let outcome = refusal_outcome(Stage::Data, Some(552), "5.3.4 message too big", Vec::new());
    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.smtp_code, Some(552));
    assert_eq!(refusal.recipient, LEAD);
}

#[test]
fn a_rejection_carrying_no_reply_code_is_not_a_definite_refusal() {
    // A `RejectedRecipient` can hold `None` when the socket died between the
    // command and the reply. That is a dropped connection wearing a refusal's
    // clothes.
    let outcome = refusal_outcome(
        Stage::RcptTo,
        None,
        "",
        vec![rejected(LEAD, None, "no such user")],
    );
    assert!(
        in_band_refusals(&outcome, LEAD).is_empty(),
        "no code, no bounce"
    );
}

#[test]
fn an_accepted_send_is_never_a_bounce() {
    // A `2xx` after the dot means the message was delivered to somebody. A
    // recipient refused earlier is still on `send_attempt` and in the
    // transcript; what it is not is a bounce.
    let mut outcome = refusal_outcome(
        Stage::Data,
        Some(250),
        "250 2.0.0 OK",
        vec![rejected(
            "cc@prospect.test",
            Some(550),
            "5.1.1 user unknown",
        )],
    );
    outcome.accepted = true;
    assert!(in_band_refusals(&outcome, LEAD).is_empty());
}

// ═════════════════════════════════════════════════════════════════════════════
// What a definite refusal records
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn a_five_one_one_at_rcpt_to_is_a_hard_bounce_that_suppresses_the_address() {
    let text = "5.1.1 <dana@prospect.test>: Recipient address rejected: User unknown";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(550),
        text,
        vec![rejected(LEAD, Some(550), text)],
    );

    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.recipient, LEAD);
    assert!(refusal.is_lead);
    assert_eq!(refusal.schema.class, "hard");
    assert!(
        refusal.schema.suppresses_recipient,
        "a permanent user-unknown is terminal and suppresses the address"
    );
    assert!(
        !refusal.schema.retryable,
        "a hard bounce is not re-slotted; hard and soft are different facts"
    );
    assert_eq!(refusal.smtp_code, Some(550));
    assert_eq!(refusal.enhanced_code.as_deref(), Some("5.1.1"));
}

#[test]
fn the_diagnostic_keeps_the_servers_own_words_and_adds_the_registry_meaning() {
    // Stored rather than looked up at read time: the registry is a judgement of
    // ours that can change, and the sentence an operator was shown when a lead
    // was suppressed must not silently become a different sentence.
    let text = "5.1.1 <dana@prospect.test>: Recipient address rejected: User unknown";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(550),
        text,
        vec![rejected(LEAD, Some(550), text)],
    );
    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);

    assert!(
        refusal.diagnostic_text.contains("User unknown"),
        "the receiver's own words survive: {}",
        refusal.diagnostic_text
    );
    let meaning = EnhancedStatus::new(5, 1, 1)
        .expect("5.1.1 is well formed")
        .meaning()
        .expect("5.1.1 is in the registry");
    assert!(
        refusal.diagnostic_text.contains(meaning),
        "an operator should not have to look 5.1.1 up: {}",
        refusal.diagnostic_text
    );
}

#[test]
fn a_temporary_refusal_is_soft_retryable_and_suppresses_nobody() {
    // Soft is a retry with backoff; hard is terminal. A full mailbox is not a
    // dead address and must never cost the product a real prospect.
    let text = "4.2.2 <dana@prospect.test>: Recipient address rejected: mailbox is full";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(452),
        text,
        vec![rejected(LEAD, Some(452), text)],
    );

    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.schema.class, "soft");
    assert!(
        !refusal.schema.suppresses_recipient,
        "a full mailbox is not a dead one"
    );
    assert!(
        refusal.schema.retryable,
        "a soft bounce earns another attempt"
    );
}

#[test]
fn a_greylist_is_soft_and_names_the_rule_that_actually_decided_it() {
    // `classified_by` is the column an operator reads when arguing about a
    // classification. Answering "why soft" with a rule that did not decide it
    // is the failure this column exists to prevent.
    //
    // Note the wording: "try again later" is a `RATE_LIMIT_PATTERNS` token and
    // the classifier tests it *before* the greylist list, so a greylist notice
    // phrased that way is a throttle and not a bounce at all. That ordering is
    // `tp_domain`'s to decide; this test asserts what the send path records for
    // a verdict that does reach the greylist arm.
    let text = "greylisted, please retry in 15 minutes";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(450),
        text,
        vec![rejected(LEAD, Some(450), text)],
    );
    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.schema.class, "soft");
    assert_eq!(refusal.schema.classified_by, "greylist_pattern");
}

#[test]
fn an_uncorroborated_permanent_code_is_recorded_but_flagged_unconfirmed() {
    // Where the evidence is suggestive but not decisive the row says so. The
    // alternative — asserting a clean hard bounce, or dropping the row — is
    // either a lie or a lost signal.
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(550),
        "denied",
        vec![rejected(LEAD, Some(550), "denied")],
    );
    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.schema.class, "hard");
    assert!(
        refusal.schema.unconfirmed,
        "nothing corroborated the bare reply code"
    );
    assert_eq!(refusal.schema.classified_by, "basic_code");
}

// ═════════════════════════════════════════════════════════════════════════════
// The outcomes that are facts about us, not about the recipient
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn a_throttle_is_a_capacity_signal_and_moves_no_bounce_rate() {
    let text = "4.7.28 unusual rate of mail from this sender";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(451),
        text,
        vec![rejected(LEAD, Some(451), text)],
    );
    assert!(
        in_band_refusals(&outcome, LEAD).is_empty(),
        "a rate limit is about us; counting it as a bounce would pause the campaign for \
         sending too fast rather than for sending to bad addresses"
    );
}

#[test]
fn our_own_authentication_failure_never_suppresses_a_prospect() {
    let text = "5.7.23 SPF validation failed";
    let outcome = refusal_outcome(
        Stage::MailFrom,
        Some(550),
        text,
        vec![rejected(LEAD, Some(550), text)],
    );
    assert!(
        in_band_refusals(&outcome, LEAD).is_empty(),
        "an SPF failure is our DNS problem; deleting a lead over it is unforgivable"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Attribution
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn only_the_sends_own_lead_is_attributed_to_the_lead() {
    // A `Cc` or `Bcc` the campaign policy added is somebody else. Attributing
    // its bounce to the lead would put a bounce on a person the receiver never
    // mentioned.
    let text = "5.1.1 user unknown";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(550),
        text,
        vec![
            rejected(LEAD, Some(550), text),
            rejected("assistant@prospect.test", Some(550), text),
        ],
    );

    let refusals = in_band_refusals(&outcome, LEAD);
    assert_eq!(refusals.len(), 2, "both refused addresses are recorded");
    let lead = refusals
        .iter()
        .find(|refusal| refusal.recipient == LEAD)
        .expect("the lead's own refusal");
    let other = refusals
        .iter()
        .find(|refusal| refusal.recipient != LEAD)
        .expect("the other recipient's refusal");
    assert!(lead.is_lead);
    assert!(
        !other.is_lead,
        "a bounce for a Cc is not a bounce for the lead"
    );
}

#[test]
fn the_lead_is_matched_without_regard_to_case_or_surrounding_space() {
    let text = "5.1.1 user unknown";
    let outcome = refusal_outcome(
        Stage::RcptTo,
        Some(550),
        text,
        vec![rejected(" Dana@Prospect.TEST ", Some(550), text)],
    );
    let refusals = in_band_refusals(&outcome, LEAD);
    assert!(
        only(&refusals).is_lead,
        "an address the receiver echoed back in a different case is still the lead"
    );
}

#[test]
fn a_transaction_level_refusal_is_a_fact_about_the_address_the_send_targets() {
    // No per-recipient list: the receiver refused the transaction at `MAIL
    // FROM` or at the `DATA` command. The address it is a fact about is the one
    // this send exists to reach.
    let text = "5.1.1 recipient rejected";
    let outcome = refusal_outcome(Stage::MailFrom, Some(550), text, Vec::new());
    let refusals = in_band_refusals(&outcome, LEAD);
    let refusal = only(&refusals);
    assert_eq!(refusal.recipient, LEAD);
    assert!(refusal.is_lead);
}

// ═════════════════════════════════════════════════════════════════════════════
// The judgement belongs to the classifier, not to the send path
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn every_recorded_class_is_the_one_schema_class_derived() {
    // The send path supplies evidence and applies consequences. It is not
    // permitted an opinion about the class, so for every reply here the
    // recorded row must equal `schema_class` of the classifier's verdict —
    // including for the replies where the answer is "not a bounce at all".
    let replies: &[(u16, &str, Stage)] = &[
        (550, "5.1.1 user unknown", Stage::RcptTo),
        (550, "5.1.2 host unknown", Stage::RcptTo),
        (452, "4.2.2 mailbox is full", Stage::RcptTo),
        (450, "greylisted, please retry in 15 minutes", Stage::RcptTo),
        (552, "5.3.4 message file too big", Stage::Data),
        (
            554,
            "very low reputation of the sending ip address",
            Stage::Data,
        ),
        (451, "4.7.28 unusual rate of mail", Stage::RcptTo),
        (550, "5.7.23 SPF validation failed", Stage::MailFrom),
        (550, "denied", Stage::RcptTo),
    ];

    for &(code, text, stage) in replies {
        let outcome = refusal_outcome(
            stage,
            Some(code),
            text,
            vec![rejected(LEAD, Some(code), text)],
        );
        let refusals = in_band_refusals(&outcome, LEAD);
        // The per-recipient verdict is classified at `RcptTo`, which is the
        // stage `rejected()` builds; compare against that same verdict.
        let expected = schema_class(&verdict_for(code, text, Stage::RcptTo));

        match expected {
            Some(schema) => {
                let refusal = only(&refusals);
                assert_eq!(
                    refusal.schema, schema,
                    "the send path invented a class for {code} {text:?}"
                );
            }
            None => assert!(
                refusals.is_empty(),
                "{code} {text:?} is not a bounce and must not be recorded"
            ),
        }
    }
}

#[test]
fn the_in_band_vocabulary_is_the_one_the_schema_defines() {
    // These two constants are what the send path binds into every row it
    // writes. They are the schema's words — migration 0114 for the source and
    // 0183 for the correlation method — and not strings this path invented.
    assert_eq!(SOURCE_SMTP_REPLY, "smtp_reply");
    assert_eq!(
        CORRELATION_IN_BAND, "in_band",
        "an in-band refusal is observed by the worker holding the send; claiming a lookup \
         happened would make the correlation-quality reads measure a lookup that never ran"
    );
}
