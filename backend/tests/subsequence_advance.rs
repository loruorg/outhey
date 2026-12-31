//! Walking a sub-sequence: the tick has to read the track a lead is standing
//! on, not the one the campaign starts on.
//!
//! # The defect this pins
//!
//! `plan_due_leads` resolved `main_track` once per tick, walked **every** due
//! lead down the main spine's step list, and passed that track's id to
//! `repo::scheduled_send::advance_lead`, which writes `current_track_id`
//! unconditionally. So a lead that `repo::subsequence::enter` had just moved
//! onto a sub-sequence was dragged back onto the main spine by the next tick —
//! and was sent a main-track step on the way. `campaign_lead.current_track_id`
//! was written by everybody and read by nobody, which is why the sub-sequence
//! surface (CRUD, triggers, `move_leads`, the members list) could all be
//! correct and the feature still not work.
//!
//! The reset is **not** a lead finishing a sub-sequence and returning to main.
//! That case cannot exist: `sequence_track_rejoin_only_branch` in migration
//! 0101 permits `on_complete = 'rejoin_main'` only for `kind = 'branch'`, so a
//! sub-sequence track is always `terminate`, and no column records the step the
//! lead left. Entering one is a one-way move — `repo::subsequence::leave` says
//! the same. So the write was wrong, not merely unconditional.
//!
//! # Why two advances
//!
//! One advance proves the first step comes off the right track. It does not
//! prove the *pointer* survived, because the tick re-reads
//! `current_track_id` at the top of the next pass. The bug lives in that
//! second read, so every walk below applies the write the planner applies —
//! the track the decision names and the position of the step it chose — and
//! then advances again.
//!
//! No database is involved: [`Itinerary::advance`] is the whole decision, and
//! it is the same call the tick makes with the same two lead columns.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::jobs::send_email::campaign_tick::{Advance, Itinerary, PlanTally, TrackPlan};
use tp_db::repo::sequence::{SequenceStepRow, SequenceTrackRow};
use tp_domain::ids::{SequenceStepId, SequenceVersionId, SubsequenceId, TrackId};

/// A track of one version. `on_complete` is `terminate` for everything that is
/// not a branch, which is the constraint's own rule.
fn track(
    kind: &str,
    version: SequenceVersionId,
    subsequence: Option<SubsequenceId>,
) -> SequenceTrackRow {
    SequenceTrackRow {
        id: TrackId::new(),
        sequence_version_id: version,
        kind: kind.to_owned(),
        name: format!("{kind}-{}", subsequence.is_some()),
        parent_track_id: None,
        depth: 0,
        position: 1,
        on_complete: "terminate".to_owned(),
        subsequence_id: subsequence,
    }
}

fn step(version: SequenceVersionId, track: TrackId, position: i16, kind: &str) -> SequenceStepRow {
    SequenceStepRow {
        id: SequenceStepId::new(),
        sequence_version_id: version,
        track_id: track,
        position,
        kind: kind.to_owned(),
        enabled: true,
        delay_days: 2,
        delay_hours: 0,
        delay_minutes: 0,
        delay_day_basis: "sending_days".to_owned(),
        thread_under_step_id: None,
        task_title: (kind == "manual_task").then(|| "call them".to_owned()),
        task_instructions: None,
        task_channel: (kind == "manual_task").then(|| "call".to_owned()),
        task_due_in_days: None,
        task_assignee_strategy: None,
        task_timeout_days: 0,
        branch_combinator: None,
        branch_true_track_id: None,
        branch_on_unmatched: "continue".to_owned(),
        goal_lead_label_id: None,
        goal_exits_lead: false,
        exit_reason: None,
        webhook_url: None,
    }
}

fn email(version: SequenceVersionId, track: TrackId, position: i16) -> SequenceStepRow {
    step(version, track, position, "email")
}

/// The two `campaign_lead` columns an advance writes and the next advance reads
/// back. Nothing else of the enrolment takes part in the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pointer {
    track: Option<TrackId>,
    step_index: i32,
}

impl Pointer {
    /// Where `repo::subsequence::enter` leaves a lead: on the target track, at
    /// index zero, whatever it was walking before.
    const fn entered(track: TrackId) -> Self {
        Self {
            track: Some(track),
            step_index: 0,
        }
    }
}

/// One planner pass over one lead: decide, then write the pointer exactly as
/// `plan_due_leads` writes it — `Advance::Send`'s own track and the position of
/// the step it chose, which are the arguments it hands `advance_lead`.
fn walk(itinerary: &Itinerary, pointer: Pointer) -> (Pointer, SequenceStepId) {
    match itinerary.advance(pointer.track, pointer.step_index) {
        Some(Advance::Send { track, step, .. }) => (
            Pointer {
                track: Some(track.id),
                step_index: i32::from(step.position),
            },
            step.id,
        ),
        other => panic!("expected a step to send, got {other:?}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The walk
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_lead_moved_onto_a_subsequence_walks_it_and_is_still_on_it_after_two_advances() {
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let main_steps = vec![
        email(version, main.id, 1),
        email(version, main.id, 2),
        email(version, main.id, 3),
    ];
    let sub_steps = vec![email(version, sub.id, 1), email(version, sub.id, 2)];

    let mut itinerary = Itinerary::new(TrackPlan {
        track: main.clone(),
        steps: main_steps.clone(),
    });
    itinerary.add(TrackPlan {
        track: sub.clone(),
        steps: sub_steps.clone(),
    });

    // The lead had step one of the main spine, then a trigger moved it.
    let pointer = Pointer::entered(sub.id);

    // ── advance one ─────────────────────────────────────────────────────────
    let (pointer, sent) = walk(&itinerary, pointer);
    assert_eq!(
        pointer.track,
        Some(sub.id),
        "the first advance wrote the main track back over the lead's pointer — \
         the whole sub-sequence feature is this one column surviving a tick"
    );
    assert_eq!(
        sent, sub_steps[0].id,
        "a lead on a sub-sequence must be sent the sub-sequence's first step"
    );
    assert_eq!(pointer.step_index, 1);

    // ── advance two ─────────────────────────────────────────────────────────
    //
    // The advance that could not be reached before: with the pointer reset,
    // this pass read the main spine and sent main step two.
    let (pointer, sent) = walk(&itinerary, pointer);
    assert_eq!(pointer.track, Some(sub.id), "the lead drifted back to main");
    assert_eq!(sent, sub_steps[1].id);
    assert!(
        !main_steps.iter().any(|step| step.id == sent),
        "the second advance sent a main-spine step to a lead on a sub-sequence"
    );
    assert_eq!(pointer.step_index, 2);

    // ── the deliberate landing ──────────────────────────────────────────────
    //
    // Off the end of a `terminate` track. Not a silent return to the main
    // spine, which would re-send steps this person has already had.
    match itinerary.advance(pointer.track, pointer.step_index) {
        Some(Advance::Finish { track }) => assert_eq!(
            track.id, sub.id,
            "the finish must be attributed to the track that ran out"
        ),
        other => panic!("a two-step sub-sequence has nothing after step two: {other:?}"),
    }
}

#[test]
fn the_next_send_is_dated_from_the_lead_s_own_track() {
    // `following` is what `due_after` turns into `next_send_at`. Taken from the
    // main spine it would date a sub-sequence lead by a delay from a step list
    // it is not walking.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let main_steps = vec![email(version, main.id, 1), email(version, main.id, 2)];
    let sub_steps = vec![email(version, sub.id, 1), email(version, sub.id, 2)];

    let mut itinerary = Itinerary::new(TrackPlan {
        track: main.clone(),
        steps: main_steps.clone(),
    });
    itinerary.add(TrackPlan {
        track: sub.clone(),
        steps: sub_steps.clone(),
    });

    match itinerary.advance(Some(sub.id), 0) {
        Some(Advance::Send { following, .. }) => assert_eq!(
            following.map(|step| step.id),
            Some(sub_steps[1].id),
            "the step after a sub-sequence step is the sub-sequence's, not the spine's"
        ),
        other => panic!("expected a send: {other:?}"),
    }
}

#[test]
fn a_disabled_step_and_a_non_email_step_are_passed_over_on_a_subsequence_too() {
    // The main spine has always skipped both. A sub-sequence walked with
    // `position + 1` arithmetic instead of the same search would stall on the
    // manual task and send nothing ever again.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let mut disabled = email(version, sub.id, 3);
    disabled.enabled = false;
    let sub_steps = vec![
        email(version, sub.id, 1),
        step(version, sub.id, 2, "manual_task"),
        disabled,
        email(version, sub.id, 4),
    ];

    let mut itinerary = Itinerary::new(TrackPlan {
        track: main,
        steps: vec![],
    });
    itinerary.add(TrackPlan {
        track: sub.clone(),
        steps: sub_steps.clone(),
    });

    let (pointer, sent) = walk(&itinerary, Pointer::entered(sub.id));
    assert_eq!(sent, sub_steps[0].id);
    let (_, sent) = walk(&itinerary, pointer);
    assert_eq!(
        sent, sub_steps[3].id,
        "the manual task and the disabled step are not emails to send"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The main spine, unchanged
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_lead_on_the_main_spine_still_walks_the_main_spine() {
    // The correction must not overshoot: the ordinary lead is the overwhelming
    // majority and its pointer is the main track's id.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let main_steps = vec![email(version, main.id, 1), email(version, main.id, 2)];

    let mut itinerary = Itinerary::new(TrackPlan {
        track: main.clone(),
        steps: main_steps.clone(),
    });
    itinerary.add(TrackPlan {
        track: sub.clone(),
        steps: vec![email(version, sub.id, 1)],
    });

    let (pointer, sent) = walk(
        &itinerary,
        Pointer {
            track: Some(main.id),
            step_index: 0,
        },
    );
    assert_eq!(pointer.track, Some(main.id));
    assert_eq!(sent, main_steps[0].id);

    let (pointer, sent) = walk(&itinerary, pointer);
    assert_eq!(pointer.track, Some(main.id));
    assert_eq!(sent, main_steps[1].id);
}

#[test]
fn a_lead_with_no_track_pointer_at_all_is_on_the_main_spine() {
    // `campaign_lead.current_track_id` is nullable and `enrol_lead` fills it,
    // but a row that predates its own enrolment path must not be stranded.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let main_steps = vec![email(version, main.id, 1)];
    let itinerary = Itinerary::new(TrackPlan {
        track: main.clone(),
        steps: main_steps.clone(),
    });

    let (pointer, sent) = walk(
        &itinerary,
        Pointer {
            track: None,
            step_index: 0,
        },
    );
    assert_eq!(pointer.track, Some(main.id));
    assert_eq!(sent, main_steps[0].id);
}

// ─────────────────────────────────────────────────────────────────────────────
// A pointer that cannot be resolved
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_track_the_tick_could_not_read_is_refused_rather_than_treated_as_the_spine() {
    // The failure mode the fallback would reintroduce: a lead whose
    // sub-sequence track cannot be read is handed the main track's step list
    // and sent copy from a sequence it never entered. Refusing it is visible
    // in `PlanTally::unresolved_track`; sending is not visible at all.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let itinerary = Itinerary::new(TrackPlan {
        track: main,
        steps: vec![email(version, TrackId::new(), 1)],
    });

    assert!(
        itinerary.advance(Some(TrackId::new()), 0).is_none(),
        "an unresolvable track must not silently become the main spine"
    );
}

#[test]
fn a_refused_lead_keeps_the_tick_from_reporting_that_nothing_was_due() {
    // A lead the planner declines every minute for ever is the kind of stuck
    // that has to reach a log line.
    let quiet = PlanTally::default();
    assert!(!quiet.changed());
    let stuck = PlanTally {
        unresolved_track: 1,
        ..PlanTally::default()
    };
    assert!(stuck.changed());
}

// ─────────────────────────────────────────────────────────────────────────────
// Building the itinerary
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_track_plan_keeps_only_the_steps_of_its_own_track() {
    // The tick reads every off-spine track's steps in one query and splits them
    // here. A split that let another track's rows through would put a lead on a
    // sub-sequence one `find` away from a main-spine step.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let batch = vec![
        email(version, main.id, 1),
        email(version, sub.id, 1),
        email(version, main.id, 2),
        email(version, sub.id, 2),
    ];

    let plan = TrackPlan::of(sub.clone(), &batch);
    assert_eq!(plan.steps.len(), 2);
    assert!(plan.steps.iter().all(|step| step.track_id == sub.id));
    assert_eq!(plan.email_after(0).map(|step| step.id), Some(batch[1].id));
}

#[test]
fn the_itinerary_reports_which_tracks_it_already_holds() {
    // `holds` is what stops the tick re-reading the main spine as though it
    // were an off-spine track, and what makes the extra read happen at all.
    let version = SequenceVersionId::new();
    let main = track("main", version, None);
    let sub = track("subsequence", version, Some(SubsequenceId::new()));
    let stranger = TrackId::new();

    let mut itinerary = Itinerary::new(TrackPlan {
        track: main.clone(),
        steps: vec![],
    });
    assert!(itinerary.holds(main.id));
    assert!(!itinerary.holds(sub.id));
    assert!(!itinerary.holds(stranger));

    itinerary.add(TrackPlan {
        track: sub.clone(),
        steps: vec![],
    });
    assert!(itinerary.holds(sub.id));
    assert_eq!(itinerary.plans().count(), 2);
    assert_eq!(itinerary.main().track.id, main.id);
}
