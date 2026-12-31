//! Per-lead admission at enqueue.
//!
//! # The property this file is about
//!
//! `admit` has no error variant. One unrenderable lead, one suppressed address,
//! one row whose email never parsed — none of them can propagate out of the
//! batch loop, because there is nothing to propagate. Each is a decision with a
//! reason from the closed catalogue, and the loop moves on.
//!
//! That is the difference the brief asks for: in the competitor, a single bad
//! lead can stall a live campaign and the operator's only evidence is a
//! spinner. Here, thirty-nine thousand nine hundred leads go out and the
//! hundred that did not are grouped by reason on the audience screen.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed so a database-gated skip announces itself, because
// a skip nobody can see is indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use tp_app::services::sending::{
    AdmissionPolicy, LeadFacts, RequiredVariable, VariableResolution, admit,
};
use tp_domain::ids::LeadId;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
        .expect("valid")
        .with_timezone(&Utc)
}

fn policy() -> AdmissionPolicy {
    AdmissionPolicy {
        allow_risky_emails: false,
        stop_on_reply: true,
        stop_company_on_reply: false,
        stop_on_goal_reached: true,
        limit_per_company_per_day: Some(1),
        per_lead_timezone: false,
        exclude_active_in_other_campaigns: true,
    }
}

fn lead(email: &str) -> LeadFacts {
    LeadFacts {
        lead_id: LeadId::new(),
        email: email.to_owned(),
        company_domain: email.split('@').nth(1).map(str::to_owned),
        ..LeadFacts::default()
    }
}

fn needs(key: &str, resolution: VariableResolution) -> Vec<RequiredVariable> {
    vec![RequiredVariable {
        key: key.to_owned(),
        resolution,
    }]
}

// ─────────────────────────────────────────────────────────────────────────────
// One bad lead never halts the batch
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_batch_containing_every_kind_of_bad_lead_still_admits_the_good_ones() {
    // The whole deliverable, in one test. Ten leads, nine of them broken in a
    // different way, and the tenth still goes out.
    let mut broken_deleted = lead("a@example.com");
    broken_deleted.deleted = true;
    let mut broken_unsub = lead("b@example.com");
    broken_unsub.unsubscribed = true;
    let mut broken_suppressed = lead("c@example.com");
    broken_suppressed.suppressed = true;
    let mut broken_replied = lead("d@example.com");
    broken_replied.replied = true;
    let mut broken_bounced = lead("e@example.com");
    broken_bounced.bounced = true;
    let mut broken_invalid = lead("f@example.com");
    broken_invalid.invalid_address = true;
    let mut broken_risky = lead("g@example.com");
    broken_risky.risky_unverified = true;
    let mut broken_duplicate = lead("h@example.com");
    broken_duplicate.duplicate_of_enrolled = true;
    let mut broken_elsewhere = lead("i@example.com");
    broken_elsewhere.live_in_other_campaign = true;
    let good = lead("dana@example.com");

    let batch = [
        broken_deleted,
        broken_unsub,
        broken_suppressed,
        broken_replied,
        broken_bounced,
        broken_invalid,
        broken_risky,
        broken_duplicate,
        broken_elsewhere,
        good,
    ];

    let decisions: Vec<_> = batch
        .iter()
        .map(|person| admit(person, &[], policy(), 0, now()))
        .collect();

    assert_eq!(decisions.len(), 10, "every lead produced a decision");
    assert_eq!(
        decisions.iter().filter(|d| d.is_admitted()).count(),
        1,
        "exactly the clean lead is admitted"
    );
    assert!(
        decisions.iter().all(|d| !d.reason.is_empty()),
        "every refusal names why"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one case per admission reason the check constraint accepts; the \
              exhaustive list is the point of the test and splitting it would let a \
              dropped case pass unnoticed"
)]
fn every_reason_this_can_produce_is_one_the_column_accepts() {
    // `campaign_lead_admission_reason_valid` is a check constraint. A reason
    // that drifts fails the write rather than the send, which would look like
    // admission silently doing nothing.
    const ACCEPTED: &[&str] = &[
        "ok",
        "missing_variable",
        "render_failed",
        "header_injection_blocked",
        "suppressed",
        "unsubscribed",
        "replied",
        "company_replied",
        "bounced",
        "auto_reply_deferred",
        "goal_reached",
        "invalid_address",
        "risky_unverified",
        "duplicate_lead",
        "no_timezone",
        "excluded_by_other_campaign",
        "manually_excluded",
        "removed_from_list",
        "campaign_cap_reached",
        "company_cap_reached",
        "paused_lead",
    ];

    let mut produced = Vec::new();
    let cases: Vec<(LeadFacts, AdmissionPolicy, i32, Vec<RequiredVariable>)> = vec![
        (lead("ok@example.com"), policy(), 0, Vec::new()),
        (
            {
                let mut person = lead("x@example.com");
                person.deleted = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.unsubscribed = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.suppressed = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.replied = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.company_replied = true;
                person
            },
            AdmissionPolicy {
                stop_company_on_reply: true,
                ..policy()
            },
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.goal_reached = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.bounced = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.out_of_office_until = Some(now() + chrono::Duration::days(3));
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.manually_excluded = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.live_in_other_campaign = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.duplicate_of_enrolled = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.invalid_address = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            {
                let mut person = lead("x@example.com");
                person.risky_unverified = true;
                person
            },
            policy(),
            0,
            Vec::new(),
        ),
        (
            lead("x@example.com"),
            AdmissionPolicy {
                per_lead_timezone: true,
                ..policy()
            },
            0,
            Vec::new(),
        ),
        (lead("x@example.com"), policy(), 5, Vec::new()),
        (
            lead("x@example.com"),
            policy(),
            0,
            needs("company", VariableResolution::None),
        ),
    ];

    for (person, rules, company_sends, required) in cases {
        produced.push(admit(&person, &required, rules, company_sends, now()).reason);
    }

    for reason in &produced {
        assert!(
            ACCEPTED.contains(reason),
            "`{reason}` is not a value campaign_lead_admission.reason accepts"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The missing-variable path
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_lead_missing_company_with_no_fallback_is_held_and_names_the_tag() {
    let decision = admit(
        &lead("dana@example.com"),
        &needs("company", VariableResolution::None),
        policy(),
        0,
        now(),
    );
    assert_eq!(decision.decision, "held");
    assert_eq!(decision.reason, "missing_variable");
    assert_eq!(decision.missing_variables, vec!["company".to_owned()]);
    assert!(
        decision.is_recoverable(),
        "an enrichment write must bring this lead back without a re-import"
    );
}

#[test]
fn a_lead_missing_company_with_a_fallback_is_sent_to() {
    let decision = admit(
        &lead("dana@example.com"),
        &needs("company", VariableResolution::FallbackText),
        policy(),
        0,
        now(),
    );
    assert!(decision.is_admitted());
    assert!(decision.missing_variables.is_empty());
}

#[test]
fn drop_sentence_also_sends() {
    let decision = admit(
        &lead("dana@example.com"),
        &needs("company", VariableResolution::DropSentence),
        policy(),
        0,
        now(),
    );
    assert!(decision.is_admitted());
    assert!(VariableResolution::DropSentence.sends_anyway());
    assert!(!VariableResolution::HoldLead.sends_anyway());
    assert!(!VariableResolution::None.sends_anyway());
}

#[test]
fn a_lead_with_the_value_is_admitted_whatever_the_resolution() {
    let mut person = lead("dana@example.com");
    person
        .variable_values
        .insert("company".to_owned(), "Acme".to_owned());
    for resolution in [
        VariableResolution::None,
        VariableResolution::HoldLead,
        VariableResolution::FallbackText,
    ] {
        assert!(
            admit(&person, &needs("company", resolution), policy(), 0, now()).is_admitted(),
            "{resolution:?} must not hold a lead that has the value"
        );
    }
}

#[test]
fn whitespace_is_not_personalisation() {
    let mut person = lead("dana@example.com");
    person
        .variable_values
        .insert("company".to_owned(), "  \t ".to_owned());
    let decision = admit(
        &person,
        &needs("company", VariableResolution::None),
        policy(),
        0,
        now(),
    );
    assert_eq!(decision.reason, "missing_variable");
}

#[test]
fn several_missing_tags_are_all_reported_sorted_and_deduplicated() {
    let required = vec![
        RequiredVariable {
            key: "role".to_owned(),
            resolution: VariableResolution::None,
        },
        RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::None,
        },
        RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::HoldLead,
        },
    ];
    let decision = admit(&lead("dana@example.com"), &required, policy(), 0, now());
    assert_eq!(
        decision.missing_variables,
        vec!["company".to_owned(), "role".to_owned()],
        "the audience screen groups on these, so they must be stable"
    );
}

#[test]
fn only_a_missing_variable_decision_ever_carries_missing_variables() {
    // `campaign_lead_admission_missing_vars_scope` is a check constraint;
    // violating it fails the write.
    let mut person = lead("dana@example.com");
    person.suppressed = true;
    let decision = admit(
        &person,
        &needs("company", VariableResolution::None),
        policy(),
        0,
        now(),
    );
    assert_eq!(decision.reason, "suppressed");
    assert!(decision.missing_variables.is_empty());
}

// ─────────────────────────────────────────────────────────────────────────────
// Ordering: the operator must see the reason that actually decided it
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn asked_not_to_be_contacted_outranks_every_data_quality_reason() {
    let mut person = lead("dana@example.com");
    person.unsubscribed = true;
    person.risky_unverified = true;
    person.duplicate_of_enrolled = true;
    let decision = admit(
        &person,
        &needs("company", VariableResolution::None),
        policy(),
        0,
        now(),
    );
    assert_eq!(decision.reason, "unsubscribed");
    assert_eq!(decision.decision, "excluded");
}

#[test]
fn a_reply_outranks_a_missing_variable() {
    let mut person = lead("dana@example.com");
    person.replied = true;
    let decision = admit(
        &person,
        &needs("company", VariableResolution::None),
        policy(),
        0,
        now(),
    );
    assert_eq!(decision.reason, "replied");
}

// ─────────────────────────────────────────────────────────────────────────────
// Held vs excluded — the distinction the audience screen is built on
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn recoverable_reasons_are_held_and_standing_ones_are_excluded() {
    let held_cases: Vec<(&str, LeadFacts, AdmissionPolicy, i32)> = vec![
        (
            "risky_unverified",
            {
                let mut person = lead("x@example.com");
                person.risky_unverified = true;
                person
            },
            policy(),
            0,
        ),
        (
            "auto_reply_deferred",
            {
                let mut person = lead("x@example.com");
                person.out_of_office_until = Some(now() + chrono::Duration::days(2));
                person
            },
            policy(),
            0,
        ),
        ("company_cap_reached", lead("x@example.com"), policy(), 9),
        (
            "no_timezone",
            lead("x@example.com"),
            AdmissionPolicy {
                per_lead_timezone: true,
                ..policy()
            },
            0,
        ),
    ];
    for (expected, person, rules, company_sends) in held_cases {
        let decision = admit(&person, &[], rules, company_sends, now());
        assert_eq!(decision.reason, expected);
        assert!(
            decision.is_recoverable(),
            "{expected} must be re-evaluated by the sweep, not written off"
        );
    }

    let excluded_cases: Vec<(&str, LeadFacts)> = vec![
        ("unsubscribed", {
            let mut person = lead("x@example.com");
            person.unsubscribed = true;
            person
        }),
        ("suppressed", {
            let mut person = lead("x@example.com");
            person.suppressed = true;
            person
        }),
        ("invalid_address", {
            let mut person = lead("x@example.com");
            person.invalid_address = true;
            person
        }),
    ];
    for (expected, person) in excluded_cases {
        let decision = admit(&person, &[], policy(), 0, now());
        assert_eq!(decision.reason, expected);
        assert!(
            !decision.is_recoverable(),
            "{expected} is a standing decision, not a wait"
        );
    }
}

#[test]
fn an_out_of_office_lead_is_admitted_once_the_window_passes() {
    let mut person = lead("dana@example.com");
    person.out_of_office_until = Some(now() + chrono::Duration::days(3));
    assert_eq!(
        admit(&person, &[], policy(), 0, now()).reason,
        "auto_reply_deferred"
    );
    let later = now() + chrono::Duration::days(4);
    assert!(admit(&person, &[], policy(), 0, later).is_admitted());
}

#[test]
fn a_risky_address_is_admitted_once_the_operator_opts_in() {
    let mut person = lead("dana@example.com");
    person.risky_unverified = true;
    assert!(!admit(&person, &[], policy(), 0, now()).is_admitted());
    assert!(
        admit(
            &person,
            &[],
            AdmissionPolicy {
                allow_risky_emails: true,
                ..policy()
            },
            0,
            now()
        )
        .is_admitted()
    );
}

#[test]
fn the_per_company_cap_only_binds_at_or_above_the_ceiling() {
    let strict = AdmissionPolicy {
        limit_per_company_per_day: Some(3),
        ..policy()
    };
    for used in 0..3 {
        assert!(
            admit(&lead("dana@example.com"), &[], strict, used, now()).is_admitted(),
            "{used} of 3 must still be admitted"
        );
    }
    assert_eq!(
        admit(&lead("dana@example.com"), &[], strict, 3, now()).reason,
        "company_cap_reached"
    );
}

#[test]
fn no_company_cap_means_no_company_cap() {
    let relaxed = AdmissionPolicy {
        limit_per_company_per_day: None,
        ..policy()
    };
    assert!(admit(&lead("dana@example.com"), &[], relaxed, 9_999, now()).is_admitted());
}

#[test]
fn a_batch_of_forty_thousand_decisions_costs_nothing_but_arithmetic() {
    // Admission is a pure function with no allocation on the happy path beyond
    // the empty missing-variable vector. A batch loop must not need a
    // connection, a clock or a lock.
    let required = needs("company", VariableResolution::FallbackText);
    let mut admitted = 0_u32;
    for index in 0..40_000 {
        let mut person = lead("dana@example.com");
        if index % 400 == 0 {
            person.suppressed = true;
        }
        if admit(&person, &required, policy(), 0, now()).is_admitted() {
            admitted = admitted.saturating_add(1);
        }
    }
    assert_eq!(admitted, 39_900, "one in four hundred suppressed");
}

#[test]
fn variable_resolutions_parse_from_their_stored_form() {
    assert_eq!(
        VariableResolution::parse("fallback_text"),
        VariableResolution::FallbackText
    );
    assert_eq!(
        VariableResolution::parse("drop_sentence"),
        VariableResolution::DropSentence
    );
    assert_eq!(
        VariableResolution::parse("hold_lead"),
        VariableResolution::HoldLead
    );
    assert_eq!(VariableResolution::parse("none"), VariableResolution::None);
    assert_eq!(
        VariableResolution::parse("something_new"),
        VariableResolution::None,
        "an unknown resolution must fail closed, not send"
    );
}

#[test]
fn lead_facts_default_to_a_clean_slate() {
    // Every flag defaults to false, so a caller that forgets to set one gets
    // "nothing is wrong with this lead" rather than a silent exclusion.
    let blank = LeadFacts::default();
    assert!(!blank.deleted);
    assert!(!blank.suppressed);
    assert!(!blank.unsubscribed);
    assert!(blank.variable_values.is_empty());
    assert_eq!(blank.variable_values, BTreeMap::new());
}
