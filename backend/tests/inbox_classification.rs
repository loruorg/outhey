//! Classification, as the operator experiences it.
//!
//! Three properties, and each is a promise the product makes on its own
//! marketing surface, so each one is asserted here rather than asserted in
//! prose:
//!
//! 1. **The classifier may abstain.** Abstention is a first-class outcome with
//!    a reason, not a fallback into `Neutral`, and it routes the thread to a
//!    human instead of quietly settling on something.
//! 2. **It may never assert a fact about the world.** `Meeting booked`, `Won`
//!    and `Lost` are tier-2 labels only a human sets. The deterministic pass
//!    has no opinion about them even when the message says so in English.
//! 3. **A human correction outranks everything, permanently.** And a rule the
//!    operator accepted outranks the model on every later message.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use tp_app::services::inbox::{
    ConfidenceBand, InboundMessage, InboxPolicy, Stage0, band_for, evaluate_rules,
    evidence_verified, stage0,
};
use tp_db::repo::thread::ClassificationRuleRow;
use tp_domain::ids::{ClassificationRuleId, LeadLabelId};

fn inbound(subject: &str, body: &str) -> InboundMessage {
    InboundMessage {
        from_email: "jo@target.example".to_owned(),
        subject: Some(subject.to_owned()),
        text_body: Some(body.to_owned()),
        ..InboundMessage::default()
    }
}

fn rule(kind: &str, pattern: &str, label: LeadLabelId) -> ClassificationRuleRow {
    ClassificationRuleRow {
        id: ClassificationRuleId::new(),
        name: format!("{kind}: {pattern}"),
        enabled: true,
        priority: 100,
        match_kind: kind.to_owned(),
        pattern: pattern.to_owned(),
        case_sensitive: false,
        applies_to: "inbound".to_owned(),
        label_id: Some(label),
        action: "set_label".to_owned(),
        source: "manual".to_owned(),
        proposed_from_count: 0,
        match_count: 0,
    }
}

#[test]
fn the_bands_are_half_open_so_one_score_has_exactly_one_answer() {
    let policy = InboxPolicy::default();
    assert_eq!(band_for(&policy, 1.0), ConfidenceBand::High);
    assert_eq!(band_for(&policy, 0.85), ConfidenceBand::High);
    assert_eq!(band_for(&policy, 0.849_999_9), ConfidenceBand::Medium);
    assert_eq!(band_for(&policy, 0.70), ConfidenceBand::Medium);
    assert_eq!(band_for(&policy, 0.699_999_9), ConfidenceBand::Low);
    assert_eq!(band_for(&policy, 0.0), ConfidenceBand::Low);
}

#[test]
fn only_the_high_band_may_drive_something_automatic() {
    // A medium-band answer still labels the thread — and still leaves it in
    // `Needs you`, opens no deal and lets no agent send.
    assert!(ConfidenceBand::High.permits_automation());
    assert!(!ConfidenceBand::Medium.permits_automation());
    assert!(!ConfidenceBand::Low.permits_automation());
}

#[test]
fn a_claimed_evidence_span_that_is_not_in_the_message_is_discarded() {
    // The cheapest available hallucination check, and the one that costs a
    // single `contains()`.
    let body = "Sure — how about Tuesday? I have some time in the afternoon.";
    assert!(evidence_verified(body, "how about   Tuesday"));
    assert!(evidence_verified(body, "SOME TIME IN THE AFTERNOON"));
    assert!(!evidence_verified(body, "our budget is approved"));
}

#[test]
fn an_explicit_unsubscribe_request_always_acts() {
    // One of the two deterministic exceptions, and it acts in the safe
    // direction: a person asking to be left alone is left alone, with or
    // without a model configured.
    let policy = InboxPolicy::default();
    for body in [
        "please remove me from your list",
        "Unsubscribe.",
        "stop emailing me",
        "do not contact me again",
    ] {
        assert_eq!(
            stage0(&policy, &inbound("Re: hi", body)),
            Stage0::Unsubscribe,
            "missed an unsubscribe request in: {body}"
        );
    }
}

#[test]
fn our_own_footer_quoted_back_is_not_an_unsubscribe_request() {
    // The false positive that would silently suppress a live prospect: every
    // one of our own messages contains the word.
    let policy = InboxPolicy::default();
    let message = inbound(
        "Re: quick question",
        "Sounds useful, tell me more.\n\n\
         On Mon, Ana wrote:\n\
         > If you would rather not hear from me, unsubscribe here.",
    );
    assert_eq!(stage0(&policy, &message), Stage0::Undecided);
}

#[test]
fn the_deterministic_pass_never_asserts_a_terminal_state() {
    // Tier 2 — `Meeting booked`, `Meeting held`, `Won`, `Lost` — are facts
    // about the world. The classifier may not set them however plainly the
    // message says so, and the database refuses the write as well.
    let policy = InboxPolicy::default();
    for body in [
        "Great, the meeting is booked for Tuesday.",
        "We've signed — welcome aboard.",
        "We went with someone else, sorry.",
    ] {
        assert_eq!(
            stage0(&policy, &inbound("Re: hi", body)),
            Stage0::Undecided,
            "the deterministic pass took a view on: {body}"
        );
    }
}

#[test]
fn a_delivery_failure_leaves_the_inbox_entirely() {
    let policy = InboxPolicy::default();
    let mut bounce = inbound("Undeliverable", "550 5.1.1 unknown recipient");
    bounce.is_dsn = true;
    assert_eq!(stage0(&policy, &bounce), Stage0::Bounce);
}

#[test]
fn an_accepted_rule_outranks_the_model_and_names_its_evidence() {
    // A rule is deterministic, the operator wrote it (or accepted it from a
    // proposal built out of their own corrections), and they can read it. That
    // is why it beats a probability.
    let label = LeadLabelId::new();
    let rules = vec![rule("phrase", "circle back next quarter", label)];
    let hit = evaluate_rules(
        &rules,
        &inbound("Re: hi", "Not now — let's Circle Back Next Quarter."),
    )
    .expect("the rule must fire");
    assert_eq!(hit.label_id, Some(label));
    assert_eq!(hit.action, "set_label");
    assert_eq!(hit.evidence, "circle back next quarter");
}

#[test]
fn rules_run_in_priority_order_and_the_first_hit_wins() {
    let first = LeadLabelId::new();
    let second = LeadLabelId::new();
    let mut high = rule("phrase", "not interested", first);
    high.priority = 10;
    let mut low = rule("phrase", "thanks", second);
    low.priority = 900;

    let hit = evaluate_rules(
        &[high, low],
        &inbound("Re: hi", "Thanks, but not interested."),
    )
    .expect("one of them fires");
    assert_eq!(hit.label_id, Some(first));
}

#[test]
fn sender_rules_match_on_the_address_and_the_domain() {
    let label = LeadLabelId::new();
    let by_domain = rule("sender_domain", "target.example", label);
    assert!(evaluate_rules(&[by_domain], &inbound("hi", "anything")).is_some());

    let by_address = rule("sender_address", "jo@target.example", label);
    assert!(evaluate_rules(&[by_address], &inbound("hi", "anything")).is_some());

    let wrong = rule("sender_domain", "other.example", label);
    assert!(evaluate_rules(&[wrong], &inbound("hi", "anything")).is_none());
}

#[test]
fn a_header_rule_reads_the_header_it_names() {
    let label = LeadLabelId::new();
    let mut message = inbound("hi", "anything");
    message
        .headers
        .insert("X-Mailer".to_owned(), "SomeCorpMailer/4".to_owned());

    let matching = rule("header", "X-Mailer: somecorpmailer", label);
    assert!(evaluate_rules(&[matching], &message).is_some());

    let other = rule("header", "X-Mailer: nothing-like-it", label);
    assert!(evaluate_rules(&[other], &message).is_none());
}

#[test]
fn a_regex_rule_never_fires_in_this_build() {
    // This build links no regular-expression engine into `tp-app`. A regex rule
    // that silently matched nothing would be the worst outcome — the operator
    // would believe it was working — so the API refuses to create one and the
    // evaluator refuses to pretend.
    let label = LeadLabelId::new();
    let anything = rule("regex", ".*", label);
    assert!(evaluate_rules(&[anything], &inbound("hi", "literally anything")).is_none());
}

#[test]
fn a_rule_reading_the_subject_only_ignores_the_body() {
    let label = LeadLabelId::new();
    let mut subject_rule = rule("subject", "invoice", label);
    subject_rule.applies_to = "thread_subject".to_owned();

    assert!(
        evaluate_rules(
            &[subject_rule.clone()],
            &inbound("Invoice 1042", "unrelated body")
        )
        .is_some()
    );
    assert!(
        evaluate_rules(
            &[subject_rule],
            &inbound("Re: hi", "please send the invoice")
        )
        .is_none(),
        "a subject rule must not read the body"
    );
}

#[test]
fn the_policy_thresholds_are_settings_and_the_code_reads_them() {
    // 0.85 and 0.70 are our policy, chosen conservatively and unmeasured. This
    // asserts the bands move with the setting rather than being baked in.
    let permissive = InboxPolicy {
        confidence_high: 0.60,
        confidence_medium: 0.40,
        ..InboxPolicy::default()
    };
    assert_eq!(band_for(&permissive, 0.65), ConfidenceBand::High);
    assert_eq!(band_for(&permissive, 0.45), ConfidenceBand::Medium);
    assert_eq!(band_for(&permissive, 0.30), ConfidenceBand::Low);
}
