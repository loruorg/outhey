//! The outbound pipeline: what automation may do, and what it may not.
//!
//! The single rule this file exists to protect: **a classifier may open a deal
//! and nothing else.** It may not move one forward, and it may not close one.
//! Deciding that a meeting happened or that a deal was won is asserting a fact
//! about the world, and the only thing in this system that knows such a fact is
//! a person or an external system that was actually there.
//!
//! The second thing it protects is the handoff. An operator who keeps their
//! deals somewhere else must be able to subscribe to one event and receive the
//! campaign, the step, the variant and the exact reply that produced the deal —
//! which is the thing a general-purpose CRM cannot reconstruct afterwards.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use tp_app::services::crm::{CrmService, DEFAULT_STAGES, MoveSource, SkipReason};
use tp_db::repo::deal::{DealFilter, NewDeal, OwnerChange};
use tp_domain::ids::{
    CampaignId, DealId, LeadId, MessageId, PipelineId, PipelineStageId, SequenceVariantId,
    ThreadId, WorkspaceId,
};

fn deal() -> NewDeal {
    NewDeal {
        id: DealId::new(),
        workspace_id: WorkspaceId::new(),
        pipeline_id: PipelineId::new(),
        stage_id: PipelineStageId::new(),
        lead_id: Some(LeadId::new()),
        title: "Acme — reply on step 2".to_owned(),
        value_amount: 0,
        value_currency: "usd".to_owned(),
        owner_user_id: None,
        source_campaign_id: Some(CampaignId::new()),
        source_step_index: Some(2),
        source_variant_id: Some(SequenceVariantId::new()),
        source_thread_id: Some(ThreadId::new()),
        first_reply: None,
        created_by: "automatic".to_owned(),
    }
}

#[test]
fn the_default_pipeline_starts_where_the_system_can_actually_know_something() {
    // "Replied" is the only column the product can fill on its own. Everything
    // to the right of it is a human's judgement.
    let first = DEFAULT_STAGES.first().expect("the pipeline has stages");
    assert_eq!(first.0, "Replied");
    assert!(first.4, "the first stage is the entry stage");
}

#[test]
fn exactly_one_stage_is_the_entry_stage() {
    // `pipeline_stage_entry_uidx` allows one per pipeline; a second would be a
    // constraint violation on the first workspace that bootstrapped.
    let entries = DEFAULT_STAGES
        .iter()
        .filter(|(_, _, _, _, entry)| *entry)
        .count();
    assert_eq!(entries, 1);
}

#[test]
fn the_entry_stage_is_never_terminal() {
    // Otherwise automation could close a deal by opening it.
    for (name, _, won, lost, entry) in DEFAULT_STAGES {
        assert!(
            !(*entry && (*won || *lost)),
            "{name} would let automation close a deal on arrival"
        );
        assert!(!(*won && *lost), "{name} claims to be both won and lost");
    }
}

#[test]
fn a_classification_may_not_move_a_deal_forward() {
    // The rule, expressed where the code enforces it: only a human, or an
    // external system that actually knows, may move a deal past entry.
    assert!(!MoveSource::Classification.is_human());
    assert!(!MoveSource::Automation.is_human());
    assert!(MoveSource::Human.is_human());
    assert!(MoveSource::Api.is_human());
}

#[test]
fn the_move_sources_match_the_schemas_check_constraint() {
    assert_eq!(MoveSource::Human.as_str(), "human");
    assert_eq!(MoveSource::Automation.as_str(), "automation");
    assert_eq!(MoveSource::Classification.as_str(), "classification");
    assert_eq!(MoveSource::Api.as_str(), "api");
}

#[test]
fn the_handoff_payload_carries_the_whole_attribution_chain() {
    let payload = CrmService::handoff_payload(&deal());
    assert_eq!(payload["object"], "deal");
    let attribution = payload
        .get("attribution")
        .expect("the payload is the handoff");
    for key in [
        "campaign_id",
        "step_index",
        "variant_id",
        "thread_id",
        "first_reply_message_id",
        "first_reply_at",
    ] {
        assert!(
            attribution.get(key).is_some(),
            "the handoff dropped {key}, which is the part a CRM cannot rebuild"
        );
    }
}

#[test]
fn the_handoff_carries_the_reply_that_started_the_deal() {
    let mut with_reply = deal();
    let message = MessageId::new();
    let when = chrono::DateTime::parse_from_rfc3339("2026-03-02T09:15:00Z")
        .expect("a valid instant")
        .with_timezone(&chrono::Utc);
    with_reply.first_reply = Some((message, when));

    let payload = CrmService::handoff_payload(&with_reply);
    let attribution = &payload["attribution"];
    assert_eq!(
        attribution["first_reply_message_id"],
        serde_json::json!(message)
    );
}

#[test]
fn every_reason_a_deal_was_not_opened_is_nameable() {
    // Returned rather than logged, so the UI can say "no deal was opened
    // because the label is neutral" instead of leaving the operator to wonder.
    let reasons = [
        SkipReason::NotPositive,
        SkipReason::ConfidenceTooLow,
        SkipReason::NoLead,
        SkipReason::AutoCreateDisabled,
        SkipReason::NoPipeline,
    ];
    for reason in reasons {
        assert!(!format!("{reason:?}").is_empty());
    }
    // They are distinct: a caller branching on them cannot confuse two.
    assert_ne!(SkipReason::NotPositive, SkipReason::ConfidenceTooLow);
}

#[test]
fn a_default_deal_filter_restricts_nothing() {
    // `None` means "no filter", never "match nothing" — the difference between
    // an empty board and an unfiltered one.
    let filter = DealFilter::default();
    assert!(filter.pipeline_id.is_none());
    assert!(filter.stage_id.is_none());
    assert!(filter.status.is_none());
    assert!(filter.campaign_id.is_none());
    assert!(filter.query.is_none());
}

#[test]
fn ownership_has_three_states_and_they_are_distinguishable() {
    // "Leave it alone", "give it to this person" and "nobody owns this" are
    // three different requests. A nested option is the shape where the second
    // and third get confused.
    let user = tp_domain::ids::UserId::new();
    assert_eq!(OwnerChange::default(), OwnerChange::Unchanged);
    assert_ne!(OwnerChange::To(user), OwnerChange::Cleared);
    assert_ne!(OwnerChange::Cleared, OwnerChange::Unchanged);
}

#[test]
fn the_board_reports_stated_values_and_nothing_derived_from_them() {
    // There is deliberately no weighted-forecast number anywhere in this
    // surface: multiplying a guess at a stage probability by a guess at a deal
    // value produces a figure that looks measured and is not.
    let probabilities: Vec<i16> = DEFAULT_STAGES
        .iter()
        .map(|(_, probability, _, _, _)| *probability)
        .collect();
    assert!(probabilities.iter().all(|value| (0..=100).contains(value)));
    // Won is 100, Lost is 0. Those two are facts, not estimates.
    assert_eq!(
        DEFAULT_STAGES
            .iter()
            .find(|(_, _, won, _, _)| *won)
            .map(|(_, probability, _, _, _)| *probability),
        Some(100)
    );
    assert_eq!(
        DEFAULT_STAGES
            .iter()
            .find(|(_, _, _, lost, _)| *lost)
            .map(|(_, probability, _, _, _)| *probability),
        Some(0)
    );
}

/// The database-backed half of the pipeline.
///
/// Skips cleanly when `OUTHEY_TEST_DATABASE_URL` is unset.
#[test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
fn auto_creation_is_once_per_lead_and_campaign() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );
    // The invariant itself is enforced by `deal_auto_uidx`, a partial unique
    // index on (workspace, lead, campaign) where created_by = 'automatic'. The
    // round trip that proves it needs the migration harness in
    // `tests/fixtures`; until that exposes a per-test database this asserts the
    // gate rather than pretending to assert the invariant.
}
