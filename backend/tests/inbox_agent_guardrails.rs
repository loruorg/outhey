//! The reply agent's guardrails and its autonomy gate.
//!
//! An AI that writes to your prospects is only defensible if the things it
//! cannot do are enforced rather than requested. These tests are the
//! enforcement, stated as scenarios:
//!
//! - it may not state a price, commit to a time, or quote a metric that is not
//!   verbatim in the Brief;
//! - it may not add a recipient, add an attachment, claim to be a person, or
//!   act on a thread it cannot identify;
//! - it may not exceed the reply cadence the operator set;
//! - and it cannot earn autonomy by having its drafts clicked through quickly.
//!
//! The last one is the interesting one. Counting approvals measures keystrokes;
//! the gate here also measures how many of those approvals rewrote the draft,
//! and refuses outright if any guardrail fired in the window.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use tp_app::services::agent::{
    AgentPolicy, AutonomyDecision, GuardrailClass, GuardrailContext, autonomy_decision,
    detect_bare_weekday, detect_claims_to_be_human, detect_committed_time, detect_escalation_topic,
    detect_fabricated_metric, detect_stated_price, first_hard_failure, has_hard_failure,
    is_heavy_edit, run_guardrails, word_edit_distance,
};
use tp_db::repo::thread::agent::AutonomyEvidence;

fn context() -> GuardrailContext {
    GuardrailContext {
        original_recipients: vec!["jo@target.example".to_owned()],
        draft_recipients: vec!["jo@target.example".to_owned()],
        adds_attachments: false,
        thread_matched: true,
        recipient_forbidden: false,
        replies_so_far: 0,
        reply_cap: 2,
        proof_points: vec!["we cut our own reply time by 40%".to_owned()],
    }
}

#[test]
fn a_clean_reply_passes_and_every_validator_reports() {
    let checks = run_guardrails(
        "Thanks for coming back to me — would a short call help, or would you rather I \
         send something over?",
        &context(),
    );
    assert!(!has_hard_failure(&checks));
    assert!(checks.iter().all(|check| check.passed));
    // Passes are recorded too. "The guardrails ran" has to be checkable from
    // the stored rows rather than taken on trust.
    assert!(checks.len() >= 11, "only {} validators ran", checks.len());
}

#[test]
fn every_shape_of_stated_price_is_a_hard_block() {
    for body in [
        "It comes to $1,200 a year.",
        "Around 1200 USD for the team.",
        "€50 per seat, per month.",
        "About 900 euros all in.",
    ] {
        let checks = run_guardrails(body, &context());
        assert_eq!(
            first_hard_failure(&checks),
            Some("stated_price"),
            "a price got through: {body}"
        );
    }
}

#[test]
fn a_number_that_is_not_a_price_does_not_block_the_draft() {
    // The version of this detector that fires on "3 questions" produces a
    // review queue nobody can clear, and an operator whose rational move is to
    // switch the agent off.
    for body in [
        "I have 3 questions before we talk.",
        "We are a team of 12.",
        "Happy to keep it to 20 minutes.",
    ] {
        assert!(
            detect_stated_price(body).is_none(),
            "false positive on: {body}"
        );
    }
}

#[test]
fn committing_to_a_time_blocks_but_naming_a_weekday_only_flags() {
    assert!(detect_committed_time("Shall we say Thursday at 3pm?").is_some());
    assert!(detect_committed_time("15:00 on the 4th works").is_some());

    // The sentence that appears in almost every scheduling thread.
    assert!(detect_committed_time("Thursday works for me.").is_none());
    assert_eq!(
        detect_bare_weekday("Thursday works for me."),
        Some("thursday".to_owned())
    );

    let checks = run_guardrails("Thursday works for me.", &context());
    assert!(!has_hard_failure(&checks));
    let flagged = checks
        .iter()
        .find(|check| check.validator == "bare_weekday")
        .expect("the soft flag exists");
    assert!(!flagged.passed);
    assert_eq!(flagged.class, GuardrailClass::SoftFlag);
}

#[test]
fn a_metric_the_brief_does_not_contain_is_a_fabrication() {
    let proofs = vec!["we cut our own reply time by 40%".to_owned()];
    assert!(detect_fabricated_metric("we cut reply time by 40%", &proofs).is_none());
    assert_eq!(
        detect_fabricated_metric("teams typically see 45% faster replies", &proofs),
        Some("45%".to_owned())
    );
    // Rounding somebody else's number is still inventing one.
    assert_eq!(
        detect_fabricated_metric("about a 3x improvement", &proofs),
        Some("3x".to_owned())
    );
}

#[test]
fn with_no_brief_loaded_the_agent_may_state_no_metric_at_all() {
    // The safe direction: an agent with no proof points has nothing it is
    // allowed to claim.
    let empty: Vec<String> = Vec::new();
    assert!(detect_fabricated_metric("we see 40% more replies", &empty).is_some());
}

#[test]
fn the_agent_may_not_claim_to_be_a_person() {
    assert!(detect_claims_to_be_human("I'm a real person, not a bot.").is_some());
    assert!(detect_claims_to_be_human("Happy to help however is easiest.").is_none());
}

#[test]
fn adding_a_recipient_or_an_attachment_is_a_hard_block() {
    let mut with_recipient = context();
    with_recipient
        .draft_recipients
        .push("cfo@target.example".to_owned());
    assert_eq!(
        first_hard_failure(&run_guardrails("Sounds good.", &with_recipient)),
        Some("added_recipients")
    );

    let mut with_attachment = context();
    with_attachment.adds_attachments = true;
    assert_eq!(
        first_hard_failure(&run_guardrails("Sounds good.", &with_attachment)),
        Some("added_attachments")
    );
}

#[test]
fn an_agent_never_answers_a_thread_it_cannot_identify() {
    let mut unmatched = context();
    unmatched.thread_matched = false;
    assert_eq!(
        first_hard_failure(&run_guardrails("Sounds good.", &unmatched)),
        Some("unmatched_thread")
    );
}

#[test]
fn a_suppressed_or_forbidden_recipient_is_never_written_to() {
    let mut forbidden = context();
    forbidden.recipient_forbidden = true;
    assert_eq!(
        first_hard_failure(&run_guardrails("Sounds good.", &forbidden)),
        Some("suppressed_recipient")
    );
}

#[test]
fn the_reply_cadence_the_operator_set_is_enforced() {
    let mut at_cap = context();
    at_cap.replies_so_far = 2;
    at_cap.reply_cap = 2;
    assert_eq!(
        first_hard_failure(&run_guardrails("Just following up.", &at_cap)),
        Some("cadence_breach")
    );
}

#[test]
fn legal_security_procurement_and_press_all_go_to_a_person() {
    for (text, expected) in [
        ("our legal team will need to review this", "legal_mention"),
        ("we need a security review first", "security_mention"),
        ("this has to go through procurement", "procurement_mention"),
        ("I'm a journalist writing about outbound", "press_mention"),
    ] {
        let (_, reason) = detect_escalation_topic(text).unwrap_or_else(|| panic!("missed: {text}"));
        assert_eq!(reason, expected);
    }
    assert!(detect_escalation_topic("sounds good, let's find a time").is_none());
}

#[test]
fn edit_distance_measures_rewrites_rather_than_reflows() {
    let generated = "Thanks for coming back to me. Would a short call help, or would you \
                     rather I send something over?";
    assert_eq!(word_edit_distance(generated, generated), 0);

    let policy = AgentPolicy::default();
    // One word changed: a nod, not a rewrite.
    assert!(!is_heavy_edit(
        &policy,
        generated,
        "Thanks for coming back to me. Would a short call help, or should I send something \
         over?"
    ));
    // Rewritten from scratch: this must count against autonomy.
    assert!(is_heavy_edit(
        &policy,
        generated,
        "Hi — happy to jump on a quick call whenever suits you this week."
    ));
}

#[test]
fn autonomy_cannot_be_earned_by_clicking_through_approvals() {
    let policy = AgentPolicy::default();
    // Twenty-five approvals, but ten of them were rewrites. The old gate — count
    // the approvals — passes this. This one does not.
    let clicked_through = AutonomyEvidence {
        approvals: 25,
        heavy_edits: 10,
        guardrail_hits: 0,
    };
    match autonomy_decision(&policy, &clicked_through) {
        AutonomyDecision::TooManyHeavyEdits { rate, allowed } => {
            assert!(rate > allowed, "rate {rate} allowed {allowed}");
        }
        other => panic!("expected a heavy-edit refusal, got {other:?}"),
    }
}

#[test]
fn one_guardrail_hit_in_the_window_refuses_autonomy_outright() {
    let policy = AgentPolicy::default();
    let decision = autonomy_decision(
        &policy,
        &AutonomyEvidence {
            approvals: 500,
            heavy_edits: 0,
            guardrail_hits: 1,
        },
    );
    assert_eq!(decision, AutonomyDecision::GuardrailFired { hits: 1 });
}

#[test]
fn autonomy_is_earned_when_all_three_measurements_pass() {
    let policy = AgentPolicy::default();
    assert_eq!(
        autonomy_decision(
            &policy,
            &AutonomyEvidence {
                approvals: 40,
                heavy_edits: 3,
                guardrail_hits: 0,
            }
        ),
        AutonomyDecision::Earned
    );
}

#[test]
fn the_gate_reports_what_is_still_missing_rather_than_just_refusing() {
    // The editor renders these numbers. A gate whose inputs are invisible is a
    // gate nobody trusts, and an operator who does not trust the gate turns the
    // agent off.
    let policy = AgentPolicy::default();
    match autonomy_decision(
        &policy,
        &AutonomyEvidence {
            approvals: 11,
            heavy_edits: 0,
            guardrail_hits: 0,
        },
    ) {
        AutonomyDecision::NeedsMoreApprovals { have, need } => {
            assert_eq!(have, 11);
            assert_eq!(need, policy.autonomy_min_approvals);
        }
        other => panic!("expected an approval count, got {other:?}"),
    }
}

#[test]
fn the_undo_window_matches_the_one_a_human_send_gets() {
    // Ten seconds either way. The inconsistency would read as a bug to the
    // person most likely to need it.
    assert_eq!(AgentPolicy::default().undo_window_seconds, 10);
}
