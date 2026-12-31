//! The sub-sequence and tag HTTP surfaces: the shapes a client can rely on.
//!
//! Every assertion here is about the *edge* — the request bodies that are
//! refused, the errors that come back, and the promise that a move is
//! idempotent. The branching decision itself is covered in
//! `subsequence_branching.rs`.
//!
//! Two of these deserve their own sentence:
//!
//! - `POST …/subsequences/{sid}/leads` requires an `Idempotency-Key`, because a
//!   retried move without one would be indistinguishable from a second move.
//!   The structural half — a compare-and-swap on `current_track_id` — is what
//!   makes a lost retry harmless even when the key never arrives.
//! - A `filter` tree on that route is **refused**, not ignored. Silently
//!   dropping it would move whichever leads happened to be listed instead,
//!   which is usually none, and report success.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_api::v1::subsequences::{MoveLeadsRequest, RemoveLeadsRequest};
use tp_api::v1::tags::{CreateTagRequest, PatchTagRequest};
use tp_app::services::subsequence::MAX_LEADS_PER_MOVE;
use tp_db::repo::tag::{MAX_MAILBOX_TAGS, SCOPES};
use tp_domain::error::Validate;

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ── Moving leads ────────────────────────────────────────────────────────────

#[test]
fn a_move_naming_nothing_is_refused_rather_than_answered_with_a_cheerful_zero() {
    let error = MoveLeadsRequest::default()
        .validate()
        .expect_err("a move with no leads and no triggers does nothing");
    assert!(error.to_string().contains("lead_ids"));
}

#[test]
fn a_filter_tree_is_refused_out_loud_and_told_where_to_go() {
    // §4.10.12 documents `{lead_ids[] | filter{}}`. Only the first half is
    // implemented; a caller sending the second must find out from the response,
    // not from an audit six weeks later.
    let request = MoveLeadsRequest {
        lead_ids: Vec::new(),
        apply_triggers: false,
        filter: Some(serde_json::json!({"op": "and", "conditions": []})),
    };
    let error = request
        .validate()
        .expect_err("a filter is not accepted here");
    let rendered = error.to_string();
    assert!(rendered.contains("POST /leads/search"), "{rendered}");
}

#[test]
fn naming_leads_and_asking_the_triggers_at_once_is_ambiguous_and_refused() {
    // With both, the response cannot say which of the two decided a given
    // move — and "which rule moved this person" is the question a sub-sequence
    // exists to answer.
    let request = MoveLeadsRequest {
        lead_ids: vec![uuid()],
        apply_triggers: true,
        filter: None,
    };
    assert!(request.validate().is_err());
}

#[test]
fn either_half_on_its_own_is_accepted() {
    let named = MoveLeadsRequest {
        lead_ids: vec![uuid(), uuid()],
        apply_triggers: false,
        filter: None,
    };
    assert!(named.validate().is_ok());

    let automatic = MoveLeadsRequest {
        lead_ids: Vec::new(),
        apply_triggers: true,
        filter: None,
    };
    assert!(automatic.validate().is_ok());
}

#[test]
fn a_batch_over_the_ceiling_is_refused_at_the_edge() {
    // The move holds one transaction open. An unbounded batch is a lock nobody
    // can wait out, and the ceiling is a documented number rather than a
    // timeout somebody discovers in production.
    let request = MoveLeadsRequest {
        lead_ids: (0..=MAX_LEADS_PER_MOVE).map(|_| uuid()).collect(),
        apply_triggers: false,
        filter: None,
    };
    let error = request.validate().expect_err("over the ceiling");
    assert!(error.to_string().contains(&MAX_LEADS_PER_MOVE.to_string()));

    let at_the_limit = MoveLeadsRequest {
        lead_ids: (0..MAX_LEADS_PER_MOVE).map(|_| uuid()).collect(),
        apply_triggers: false,
        filter: None,
    };
    assert!(at_the_limit.validate().is_ok(), "the ceiling is inclusive");
}

#[test]
fn a_removal_must_name_somebody_and_respects_the_same_ceiling() {
    assert!(RemoveLeadsRequest::default().validate().is_err());
    assert!(
        RemoveLeadsRequest {
            lead_ids: vec![uuid()],
        }
        .validate()
        .is_ok()
    );
    assert!(
        RemoveLeadsRequest {
            lead_ids: (0..=MAX_LEADS_PER_MOVE).map(|_| uuid()).collect(),
        }
        .validate()
        .is_err()
    );
}

// ── Tags ────────────────────────────────────────────────────────────────────

#[test]
fn a_tag_name_is_validated_against_the_bound_the_column_enforces() {
    // `check (length(btrim(name)) between 1 and 40)`. Validating here turns a
    // constraint violation — which surfaces as a 500 — into a field error.
    let mut request = CreateTagRequest {
        name: "Priority".to_owned(),
        color: None,
        scope: None,
    };
    assert!(request.validate().is_ok());

    for bad in ["", "   ", &"n".repeat(41)] {
        request.name = bad.to_owned();
        assert!(request.validate().is_err(), "{bad:?} should be refused");
    }

    request.name = "n".repeat(40);
    assert!(request.validate().is_ok(), "40 is inside the bound");
}

#[test]
fn a_tag_colour_accepts_both_cases_because_this_column_does() {
    // `tag.color ~ '^#[0-9a-fA-F]{6}$'` — unlike `lead_label.color`, which is
    // lowercase-only. Copying the stricter rule here would refuse values the
    // database accepts.
    let mut request = CreateTagRequest {
        name: "Priority".to_owned(),
        color: Some("#ABCDEF".to_owned()),
        scope: None,
    };
    assert!(request.validate().is_ok());
    request.color = Some("#1a2b3c".to_owned());
    assert!(request.validate().is_ok());

    for bad in ["#abc", "abcdef", "#abcdefg", "#ghijkl"] {
        request.color = Some(bad.to_owned());
        assert!(request.validate().is_err(), "{bad} should be refused");
    }
}

#[test]
fn every_scope_the_column_admits_is_accepted_and_nothing_else_is() {
    for scope in SCOPES {
        let request = CreateTagRequest {
            name: "Priority".to_owned(),
            color: None,
            scope: Some((*scope).to_owned()),
        };
        assert!(request.validate().is_ok(), "{scope} should be accepted");
    }
    let request = CreateTagRequest {
        name: "Priority".to_owned(),
        color: None,
        scope: Some("everything".to_owned()),
    };
    assert!(request.validate().is_err());
}

#[test]
fn a_tag_patch_may_be_empty_and_may_not_be_malformed() {
    assert!(PatchTagRequest::default().validate().is_ok());

    let bad = PatchTagRequest {
        name: Some(String::new()),
        color: None,
        scope: None,
    };
    assert!(bad.validate().is_err());

    let good = PatchTagRequest {
        name: Some("Renamed".to_owned()),
        color: Some("#FFFFFF".to_owned()),
        scope: Some("campaign".to_owned()),
    };
    assert!(good.validate().is_ok());
}

#[test]
fn the_mailbox_tag_ceiling_is_the_one_the_column_enforces() {
    // 0083: `check (cardinality(tags) <= 20)`. The edge refuses the 21st with
    // a message naming the ceiling instead of letting Postgres refuse it.
    assert_eq!(MAX_MAILBOX_TAGS, 20);
}
