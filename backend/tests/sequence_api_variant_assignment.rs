//! A/Z testing: the draw is reproducible, and the row explains it.
//!
//! An A/Z test whose assignment cannot be explained is not testable. Two things
//! have to hold, and this file asserts both without a database:
//!
//! 1. **Reproducible.** The same lead, campaign, step, salt and mode always
//!    produce the same variant. `GET …/assignments/{lead_id}/explain` reruns
//!    exactly the function the sending path runs, so what an operator is shown
//!    before launch is what happens at launch.
//! 2. **Auditable.** The stored row keeps the salt, the full digest and the
//!    bucket, so the draw replays from that row alone a month later — including
//!    a draw that a human overrode, because the row still records what the hash
//!    would have chosen.
//!
//! The `consistent_letter` mode gets its own attention: if "variant B" names a
//! different population at every step, the comparison between A and B means
//! nothing, and the product would be reporting a number that measures nothing.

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

use std::collections::BTreeMap;

use tp_app::services::campaign::variants::{
    BUCKET_SPACE, Candidate, Mode, bucket_of, digest, draw,
};
use tp_db::repo::sequence::SequenceVariantRow;
use tp_domain::ids::{CampaignId, LeadId, SequenceStepId, SequenceVariantId};

const SALT: &str = "0190f2a14c3e7f0a9b216d5c4e3f2a10";

fn candidates(weights: &[(&str, u32)]) -> Vec<Candidate> {
    weights
        .iter()
        .map(|(label, weight)| Candidate {
            id: SequenceVariantId::new(),
            label: (*label).to_owned(),
            weight: *weight,
        })
        .collect()
}

// ── Reproducibility ─────────────────────────────────────────────────────────

#[test]
fn the_same_inputs_always_produce_the_same_variant() {
    let pool = candidates(&[("A", 50), ("B", 50)]);
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    let lead = LeadId::new();

    let first =
        draw(&pool, SALT, campaign, step, lead, Mode::default(), None).expect("a drawable variant");
    for _ in 0..32 {
        let again = draw(&pool, SALT, campaign, step, lead, Mode::default(), None)
            .expect("a drawable variant");
        assert_eq!(again, first, "the draw is a pure function of its inputs");
    }
}

#[test]
fn the_stored_row_replays_the_draw_without_the_candidate_set() {
    // This is what makes `GET …/assignments/{lead}` an audit rather than a log
    // line: the salt and the digest are on the row, so the bucket is
    // recomputable a month later even if every variant has since been deleted.
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    let lead = LeadId::new();
    let stored = digest(SALT, campaign, step, lead, Mode::ConsistentLetter);
    let replayed = digest(SALT, campaign, step, lead, Mode::ConsistentLetter);
    assert_eq!(stored, replayed);
    assert_eq!(
        stored.len(),
        32,
        "the column is bytea check octet_length = 32"
    );
    assert_eq!(bucket_of(&stored), bucket_of(&replayed));
}

#[test]
fn a_different_salt_reshuffles_the_whole_population() {
    // The salt is per campaign, so two campaigns over the same audience are not
    // running the same split — which is the point: otherwise a lead that always
    // lands in A is never in any campaign's B.
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    let leads: Vec<LeadId> = (0..200).map(|_| LeadId::new()).collect();

    let moved = leads
        .iter()
        .filter(|lead| {
            let one = bucket_of(&digest(
                SALT,
                campaign,
                step,
                **lead,
                Mode::ConsistentLetter,
            ));
            let other = bucket_of(&digest(
                "a-completely-different-salt",
                campaign,
                step,
                **lead,
                Mode::ConsistentLetter,
            ));
            one != other
        })
        .count();
    assert!(
        moved > 190,
        "changing the salt moved only {moved} of 200 leads; the salt is supposed to be the \
         thing that makes two campaigns independent"
    );
}

#[test]
fn a_bucket_is_always_inside_the_space_the_column_permits() {
    // `variant_assignment_bucket_range` is 0..=999999. A bucket outside it is a
    // constraint violation on the send path, which is the worst place to find
    // one.
    for _ in 0..500 {
        let value = bucket_of(&digest(
            SALT,
            CampaignId::new().as_uuid(),
            SequenceStepId::new(),
            LeadId::new(),
            Mode::IndependentPerStep,
        ));
        assert!(u64::from(value) < BUCKET_SPACE);
    }
}

// ── Consistency across steps ────────────────────────────────────────────────

#[test]
fn consistent_letter_mode_keeps_a_lead_in_one_arm_across_every_step() {
    // If it did not, "variant B" would name a different population at step 1
    // and step 4, and the comparison between them would measure nothing.
    let campaign = CampaignId::new().as_uuid();
    let lead = LeadId::new();
    let steps: Vec<SequenceStepId> = (0..6).map(|_| SequenceStepId::new()).collect();

    let buckets: Vec<u32> = steps
        .iter()
        .map(|step| bucket_of(&digest(SALT, campaign, *step, lead, Mode::ConsistentLetter)))
        .collect();
    assert!(
        buckets.windows(2).all(|pair| pair[0] == pair[1]),
        "the step is deliberately not hashed in consistent_letter mode"
    );
}

#[test]
fn independent_per_step_mode_redraws_at_every_step() {
    let campaign = CampaignId::new().as_uuid();
    let lead = LeadId::new();
    let steps: Vec<SequenceStepId> = (0..6).map(|_| SequenceStepId::new()).collect();
    let buckets: Vec<u32> = steps
        .iter()
        .map(|step| {
            bucket_of(&digest(
                SALT,
                campaign,
                *step,
                lead,
                Mode::IndependentPerStep,
            ))
        })
        .collect();
    let distinct: std::collections::BTreeSet<u32> = buckets.iter().copied().collect();
    assert!(
        distinct.len() > 1,
        "independent_per_step produced one bucket for six steps"
    );
}

#[test]
fn a_lead_that_already_holds_a_letter_keeps_it_when_a_variant_is_added_mid_flight() {
    // Adding variant C to a running test must not move the leads already in A
    // and B: their results would then be a mixture of two arms and the whole
    // comparison would be worthless.
    let pool = candidates(&[("A", 34), ("B", 33), ("C", 33)]);
    let outcome = draw(
        &pool,
        SALT,
        CampaignId::new().as_uuid(),
        SequenceStepId::new(),
        LeadId::new(),
        Mode::ConsistentLetter,
        Some("B"),
    )
    .expect("a drawable variant");
    assert_eq!(outcome.label, "B");
    assert_eq!(
        outcome.method, "sticky_letter",
        "the row has to say *why*, or nobody can tell a sticky draw from a lucky one"
    );
}

#[test]
fn a_sticky_letter_that_no_longer_exists_falls_back_to_a_fresh_draw() {
    // Variant C was deleted. Refusing to send would be worse than redrawing,
    // and the row records `deterministic_hash` rather than pretending the lead
    // is still in C.
    let pool = candidates(&[("A", 50), ("B", 50)]);
    let outcome = draw(
        &pool,
        SALT,
        CampaignId::new().as_uuid(),
        SequenceStepId::new(),
        LeadId::new(),
        Mode::ConsistentLetter,
        Some("C"),
    )
    .expect("a drawable variant");
    assert_ne!(outcome.label, "C");
    assert_eq!(outcome.method, "deterministic_hash");
}

// ── Weights ─────────────────────────────────────────────────────────────────

#[test]
fn a_zero_weight_variant_is_authored_but_never_drawn() {
    let pool = candidates(&[("A", 100), ("B", 0)]);
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    for _ in 0..300 {
        let outcome = draw(
            &pool,
            SALT,
            campaign,
            step,
            LeadId::new(),
            Mode::IndependentPerStep,
            None,
        )
        .expect("a drawable variant");
        assert_eq!(outcome.label, "A");
    }
}

#[test]
fn the_split_follows_the_weights_rather_than_the_variant_count() {
    let pool = candidates(&[("A", 90), ("B", 10)]);
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    let mut tally: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..4_000 {
        let outcome = draw(
            &pool,
            SALT,
            campaign,
            step,
            LeadId::new(),
            Mode::IndependentPerStep,
            None,
        )
        .expect("a drawable variant");
        *tally.entry(outcome.label).or_default() += 1;
    }
    let a = tally.get("A").copied().unwrap_or(0);
    let b = tally.get("B").copied().unwrap_or(0);
    assert_eq!(a + b, 4_000);
    assert!(
        (3_300..=3_900).contains(&a),
        "a 90/10 split produced {a}/{b}; a split that does not follow its weights is a \
         experiment nobody can interpret"
    );
}

#[test]
fn weights_that_do_not_sum_to_a_hundred_still_split_in_proportion() {
    // The scaling is into the weight space rather than out of it, so an
    // operator who types 3 and 1 gets 75/25 rather than a silent reject.
    let pool = candidates(&[("A", 3), ("B", 1)]);
    let campaign = CampaignId::new().as_uuid();
    let step = SequenceStepId::new();
    let mut a = 0_u32;
    for _ in 0..4_000 {
        let outcome = draw(
            &pool,
            SALT,
            campaign,
            step,
            LeadId::new(),
            Mode::IndependentPerStep,
            None,
        )
        .expect("a drawable variant");
        if outcome.label == "A" {
            a += 1;
        }
    }
    assert!(
        (2_700..=3_300).contains(&a),
        "3:1 weights produced {a} of 4000 in A"
    );
}

#[test]
fn a_step_whose_every_variant_is_paused_cannot_be_drawn_rather_than_defaulting() {
    // Returning "A" here would send copy an operator explicitly paused. `None`
    // is the honest answer, and the API turns it into a 422 that says so.
    let outcome = draw(
        &[],
        SALT,
        CampaignId::new().as_uuid(),
        SequenceStepId::new(),
        LeadId::new(),
        Mode::ConsistentLetter,
        None,
    );
    assert!(outcome.is_none());
}

// ── Drawability ─────────────────────────────────────────────────────────────

fn variant(label: &str, enabled: bool, weight: i16, paused: bool) -> SequenceVariantRow {
    SequenceVariantRow {
        id: SequenceVariantId::new(),
        sequence_step_id: SequenceStepId::new(),
        label: label.to_owned(),
        subject: Some("Quick question".to_owned()),
        body_html: None,
        body_text: Some("Hello".to_owned()),
        preheader: None,
        enabled,
        weight,
        content_hash: None,
        entered_at: chrono::DateTime::UNIX_EPOCH,
        paused_at: paused.then_some(chrono::DateTime::UNIX_EPOCH),
        paused_by_promotion: false,
    }
}

#[test]
fn the_three_ways_a_variant_leaves_the_split_are_all_honoured() {
    assert!(variant("A", true, 50, false).is_drawable());
    assert!(
        !variant("A", false, 50, false).is_drawable(),
        "disabled by an operator"
    );
    assert!(
        !variant("A", true, 50, true).is_drawable(),
        "paused, possibly by an automatic promotion"
    );
    assert!(
        !variant("A", true, 0, false).is_drawable(),
        "authored but weighted out of the split"
    );
}

// ── The database-backed half ────────────────────────────────────────────────

/// The supersession chain is what makes an override auditable, and it needs a
/// database.
///
/// Skips cleanly when `OUTHEY_TEST_DATABASE_URL` is unset, which it is in
/// this environment (SPEC.md §6: no TCP to Postgres).
#[test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
fn an_override_supersedes_rather_than_overwrites() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );
    // The invariant is enforced by `variant_assignment_live_idx`, a partial
    // unique index on (campaign, step, lead) where superseded_at is null, plus
    // `variant_assignment_manual_needs_actor`, which refuses a manual override
    // with no deciding user. The round trip needs the migration harness in
    // `tests/fixtures`; until that exposes a per-test database this asserts the
    // gate rather than pretending to assert the invariant.
}
