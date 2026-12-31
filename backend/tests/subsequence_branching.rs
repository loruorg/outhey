//! Sub-sequence branching: the two rules that make it safe to move a person
//! onto a different track automatically.
//!
//! **One.** A lead is in exactly one track. `campaign_lead.current_track_id` is
//! a single column, `campaign_lead_key` is unique per `(campaign, lead)`, and
//! `campaign_lead_one_live_sequence_idx` is unique per live lead across
//! campaigns — so "in two tracks" is not a state the schema can hold. The move
//! is a compare-and-swap on that column, and it cancels the vacated track's
//! queued sends in the same transaction, which is the part a membership
//! invariant alone does not cover.
//!
//! **Two.** An unsure classifier branches nobody. Entering a sub-sequence
//! cannot be undone: `sequence_track_rejoin_only_branch` forbids a sub-sequence
//! track from rejoining the main one, and no column records the step the lead
//! left. So a `lead_label` trigger fires only on a classification the repo
//! trusts, and everything else goes to `Needs you` — the rail the inbox already
//! has, not a second review surface nobody opens.
//!
//! Most of this file is a pure-function test of the decision, because the
//! decision is where the bug would be. The database half is gated on
//! `OUTHEY_TEST_DATABASE_URL` and skips cleanly.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::services::subsequence::{
    Facts, MAX_LEADS_PER_MOVE, ReviewReason, Routing, SubsequenceService, classifier_doubt, decide,
    phrase_matches,
};
use tp_db::WorkspaceScope;
use tp_db::repo::sequence::SubsequenceTriggerRow;
use tp_db::repo::subsequence::{CANCELLED_SEND_REASON, REMOVAL_REASON, SkipReason};
use tp_db::tx::Actor;
use tp_domain::ids::{
    CampaignId, LeadId, LeadLabelId, SubsequenceId, ThreadId, UserId, WorkspaceId,
};

fn rule(kind: &str, position: i16) -> SubsequenceTriggerRow {
    SubsequenceTriggerRow {
        subsequence_id: SubsequenceId::new(),
        position,
        kind: kind.to_owned(),
        lead_label_id: None,
        activity_event: None,
        phrases: None,
        match_mode: "exact".to_owned(),
        case_sensitive: false,
    }
}

fn label_rule(label: LeadLabelId) -> SubsequenceTriggerRow {
    let mut trigger = rule("lead_label", 1);
    trigger.lead_label_id = Some(label);
    trigger
}

fn replied(label: LeadLabelId) -> Facts {
    Facts {
        lead_id: Some(LeadId::new()),
        state: "in_sequence".to_owned(),
        replied: true,
        thread_id: Some(ThreadId::new()),
        label_id: Some(label.as_uuid()),
        ..Facts::default()
    }
}

// ── The abstain rule ────────────────────────────────────────────────────────

#[test]
fn an_abstaining_classifier_never_branches_and_always_leaves_a_thread_to_look_at() {
    // `classification_label_shape` in 0121 makes `outcome = 'abstained'` carry
    // a reason and no label. The thread may still hold a label from a
    // superseded run; branching on it would move a person on the strength of a
    // classification that was explicitly withdrawn.
    let label = LeadLabelId::new();
    let mut facts = replied(label);
    facts.classification_outcome = Some("abstained".to_owned());
    facts.abstain_reason = Some("below_threshold".to_owned());

    let routing = decide(&facts, &[label_rule(label)]);
    match routing {
        Routing::Review { thread, reason } => {
            assert_eq!(Some(thread), facts.thread_id);
            assert_eq!(reason, ReviewReason::ClassifierAbstained);
        }
        other => panic!("an unsure classifier must not branch anybody: {other:?}"),
    }
}

#[test]
fn every_abstain_reason_the_column_admits_produces_review_rather_than_a_branch() {
    // The closed list in `classification.abstain_reason`. Whichever of them the
    // classifier reports, the answer is the same: a human looks.
    let label = LeadLabelId::new();
    for reason in [
        "below_threshold",
        "evidence_missing",
        "ambiguous",
        "tier_two_label",
        "unsupported_language",
        "model_error",
        "llm_unconfigured",
    ] {
        let mut facts = replied(label);
        facts.classification_outcome = Some("abstained".to_owned());
        facts.abstain_reason = Some(reason.to_owned());
        assert!(
            matches!(decide(&facts, &[label_rule(label)]), Routing::Review { .. }),
            "`{reason}` branched a lead"
        );
    }
}

#[test]
fn a_model_label_whose_evidence_was_not_found_is_treated_as_unsure() {
    // 0121: "If the span is absent the result is discarded and the thread falls
    // to Needs review — the cheapest available hallucination check." A trigger
    // that ignored `evidence_verified` would branch on the discarded result.
    let label = LeadLabelId::new();
    let mut facts = replied(label);
    facts.classification_outcome = Some("labelled".to_owned());
    facts.classification_stage = Some("model".to_owned());
    facts.evidence_verified = Some(false);

    assert_eq!(
        classifier_doubt(&facts),
        Some(ReviewReason::EvidenceUnverified)
    );
    assert!(matches!(
        decide(&facts, &[label_rule(label)]),
        Routing::Review {
            reason: ReviewReason::EvidenceUnverified,
            ..
        }
    ));
}

#[test]
fn a_verified_model_label_branches_and_a_human_label_always_does() {
    let label = LeadLabelId::new();

    let mut verified = replied(label);
    verified.classification_outcome = Some("labelled".to_owned());
    verified.classification_stage = Some("model".to_owned());
    verified.evidence_verified = Some(true);
    assert!(matches!(
        decide(&verified, &[label_rule(label)]),
        Routing::Enter { .. }
    ));

    // The operator overrode an abstention. Their judgement is not the model's,
    // and treating it as unsure would make a manual correction do nothing.
    let mut human = replied(label);
    human.classification_outcome = Some("abstained".to_owned());
    human.label_set_by = Some("human".to_owned());
    assert_eq!(classifier_doubt(&human), None);
    assert!(matches!(
        decide(&human, &[label_rule(label)]),
        Routing::Enter { .. }
    ));
}

#[test]
fn doubt_about_a_label_does_not_disable_a_click_or_an_open() {
    // `activity` reads a fact; only `lead_label` reads a judgement. Suspending
    // every rule because the classifier hedged would be its own failure mode.
    let label = LeadLabelId::new();
    let mut click = rule("activity", 2);
    click.activity_event = Some("link_clicked".to_owned());

    let mut facts = replied(label);
    facts.clicked = true;
    facts.classification_outcome = Some("abstained".to_owned());

    assert!(matches!(
        decide(&facts, &[label_rule(label), click]),
        Routing::Enter {
            trigger_position: 2,
            ..
        }
    ));
}

#[test]
fn a_lead_with_no_thread_at_all_is_simply_unmatched() {
    // Nothing to put on the rail, and nothing to branch on. `NoMatch` is the
    // honest answer; a `Review` with no thread would be an empty promise.
    let mut facts = Facts {
        state: "in_sequence".to_owned(),
        classification_outcome: Some("abstained".to_owned()),
        ..Facts::default()
    };
    facts.thread_id = None;
    assert_eq!(
        decide(&facts, &[label_rule(LeadLabelId::new())]),
        Routing::NoMatch
    );
}

// ── Phrase rules ────────────────────────────────────────────────────────────

#[test]
fn contains_matches_the_opposite_reply_and_exact_is_why_it_is_not_the_default() {
    // The trap named in 0105 and in research §G, as an executable statement.
    let interested = vec!["interested".to_owned()];
    assert!(
        phrase_matches(Some("not interested"), &interested, "contains", false),
        "`contains` really does fire on the negation — this is what the default avoids"
    );
    assert!(!phrase_matches(
        Some("not interested"),
        &interested,
        "exact",
        false
    ));
    // Normalisation is whitespace collapse, an edge-punctuation trim, and
    // lowercasing — so a reply in the shape a mail client actually sends still
    // satisfies the default mode. The line here used to read
    // `"\n  Interested!  ".trim_end_matches('!')`, which trimmed nothing at all
    // because the trailing spaces sit *after* the bang: it looked like it
    // accounted for punctuation and did not.
    assert!(phrase_matches(
        Some("\n  Interested  "),
        &interested,
        "exact",
        false
    ));
    assert!(phrase_matches(
        Some("\n  Interested!  "),
        &interested,
        "exact",
        false
    ));
    // The edge trim does not reopen the trap it exists beside: a negation with
    // punctuation still separates the two modes.
    assert!(!phrase_matches(
        Some("Not interested!"),
        &interested,
        "exact",
        false
    ));
    assert!(phrase_matches(
        Some("Not interested!"),
        &interested,
        "contains",
        false
    ));
}

#[test]
fn phrase_matching_normalises_whitespace_and_honours_case_sensitivity() {
    let phrases = vec!["send pricing".to_owned()];
    assert!(phrase_matches(
        Some("Send   pricing\n"),
        &phrases,
        "exact",
        false
    ));
    assert!(!phrase_matches(
        Some("Send pricing"),
        &phrases,
        "exact",
        true
    ));
    assert!(!phrase_matches(None, &phrases, "contains", false));
}

// ── Ordering ────────────────────────────────────────────────────────────────

#[test]
fn triggers_combine_with_or_and_the_first_authored_one_wins() {
    // design-api.md §4.10.12: "Multiple triggers on one subsequence combine
    // with OR." Order has to be deterministic or the same lead lands in a
    // different sub-sequence on a re-run.
    let mut opened = rule("activity", 1);
    opened.activity_event = Some("email_opened".to_owned());
    let mut clicked = rule("activity", 2);
    clicked.activity_event = Some("link_clicked".to_owned());
    let first = opened.subsequence_id;

    let facts = Facts {
        opened: true,
        clicked: true,
        ..Facts::default()
    };
    match decide(&facts, &[opened, clicked]) {
        Routing::Enter {
            subsequence,
            trigger_position,
        } => {
            assert_eq!(subsequence, first);
            assert_eq!(trigger_position, 1);
        }
        other => panic!("expected the first rule to win: {other:?}"),
    }
}

#[test]
fn completed_without_reply_is_the_only_time_shaped_signal_this_schema_has() {
    // `subsequence_trigger.activity_event` admits exactly three values. There
    // is no "no open after N days" — no column holds the N — so this is the
    // closest expressible rule, and it needs both halves to be true.
    let mut trigger = rule("activity", 1);
    trigger.activity_event = Some("completed_without_reply".to_owned());

    let finished = Facts {
        state: "completed".to_owned(),
        ..Facts::default()
    };
    assert!(matches!(
        decide(&finished, std::slice::from_ref(&trigger)),
        Routing::Enter { .. }
    ));

    let answered = Facts {
        state: "completed".to_owned(),
        replied: true,
        ..Facts::default()
    };
    assert_eq!(
        decide(&answered, std::slice::from_ref(&trigger)),
        Routing::NoMatch
    );

    let still_going = Facts {
        state: "in_sequence".to_owned(),
        ..Facts::default()
    };
    assert_eq!(
        decide(&still_going, std::slice::from_ref(&trigger)),
        Routing::NoMatch
    );
}

#[test]
fn an_unknown_trigger_kind_matches_nothing_rather_than_everything() {
    // A future kind added to the check constraint must not fire by accident on
    // an older binary. Failing closed is the only safe default for a rule that
    // moves people.
    let facts = Facts {
        opened: true,
        clicked: true,
        replied: true,
        state: "completed".to_owned(),
        ..Facts::default()
    };
    assert_eq!(
        decide(&facts, &[rule("time_since_last_open", 1)]),
        Routing::NoMatch
    );
}

// ── The vocabulary the columns enforce ──────────────────────────────────────

#[test]
fn the_skip_reasons_are_distinct_and_every_one_says_what_to_do() {
    let all = [
        SkipReason::NotEnrolled,
        SkipReason::AlreadyInTrack,
        SkipReason::Terminal,
        SkipReason::NoTrackInLeadVersion,
        SkipReason::LiveInAnotherCampaign,
    ];
    let mut codes: Vec<&str> = all.iter().map(|reason| reason.as_str()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
    for reason in all {
        assert!(
            reason.explanation().len() > 30,
            "`{}` has nothing an operator can act on",
            reason.as_str()
        );
    }
}

#[test]
fn removal_uses_codes_the_columns_actually_admit() {
    // `campaign_lead.stop_reason_code` is `references drop_reason(code)` and
    // `scheduled_send.skip_reason` is a check-constrained list. An invented
    // value here is a runtime 500, not a compile error.
    assert_eq!(REMOVAL_REASON, "CANCELLED");
    assert_eq!(CANCELLED_SEND_REASON, "step_removed");
}

#[test]
fn the_move_ceiling_is_stated_rather_than_discovered() {
    const {
        assert!(MAX_LEADS_PER_MOVE >= 100);
    }
    const {
        // A move holds one transaction open; an unbounded batch is a lock
        // nobody can wait out.
        assert!(MAX_LEADS_PER_MOVE <= 10_000);
    }
}

// ── Against a real database ─────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_move_against_an_unknown_subsequence_is_not_found_rather_than_a_silent_no_op() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace = WorkspaceId::new();
    let scope = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));

    let error = SubsequenceService::new(ctx)
        .move_leads(
            &scope,
            workspace,
            CampaignId::new(),
            SubsequenceId::new(),
            &[LeadId::new()],
        )
        .await
        .expect_err("nothing with these ids exists");
    assert!(
        error.to_string().contains("not found"),
        "a move that matched nothing must say so: {error}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_move_naming_no_leads_is_refused_before_it_reaches_the_database() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace = WorkspaceId::new();
    let scope = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));

    let error = SubsequenceService::new(ctx)
        .move_leads(
            &scope,
            workspace,
            CampaignId::new(),
            SubsequenceId::new(),
            &[],
        )
        .await
        .expect_err("an empty move is a no-op request");
    assert!(error.to_string().contains("at least one"));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_empty_track_reports_zero_rather_than_failing() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace = WorkspaceId::new();
    let scope = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));

    let count = SubsequenceService::new(ctx)
        .member_count(&scope, workspace, CampaignId::new(), SubsequenceId::new())
        .await
        .expect("a count over no rows is zero, not an error");
    assert_eq!(count, 0);
}
