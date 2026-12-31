//! Inbox rotation and the limit stack.
//!
//! Two things are asserted here that nothing else can assert:
//!
//! 1. **Rotation is a pure function of a snapshot.** The same candidates, the
//!    same policy and the same seed always give the same mailbox, which is what
//!    makes re-planning a send idempotent rather than a second, different send.
//! 2. **Every refusal names itself.** "Nothing went out" has exactly one
//!    answer — the domain cap, the mailbox cap, the minimum gap, the routing
//!    rules or the wait for a provider match — and never a shrug.
//!
//! # What is still not proven
//!
//! **The claim path has no coverage.** `SendingService::claim` must (1)
//! evaluate the window, the gap and the campaign's day as reads, (2)
//! test-and-increment `mailbox_daily` under its row lock, and (3) commit the
//! compare-and-swap last, so a lost race rolls the reservation back. It
//! decrements the mailbox's day inside the transaction that commits the swap,
//! so only a real database can show any of that, and no test here opens one.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one. `the_claim_path_is_exercised_only_against_a_real_database` was
//! `#[ignore]`d and called `require_database_url`, so CI's `database` job
//! selected it; its only assertion was that the DSN string was non-empty, and
//! it then printed a note that libtest captured. It reported `ok` for the claim
//! path without touching it. Wiring a live pool in is the remaining step.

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

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use tp_app::services::sending::{
    RotationCandidate, RotationPolicy, RotationRefusal, jitter, rotate,
};
use tp_db::repo::campaign::EspRoutingRuleRow;
use tp_domain::ids::MailboxId;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
        .expect("valid")
        .with_timezone(&Utc)
}

fn policy() -> RotationPolicy {
    RotationPolicy {
        provider_matching: true,
        provider_matching_wait_minutes: 240,
        per_domain_daily_limit: None,
        mailbox_min_gap_seconds: 60,
    }
}

fn mailbox(esp: &str, domain: &str, limit: i32, used: i32) -> RotationCandidate {
    RotationCandidate {
        id: MailboxId::new(),
        domain: domain.to_owned(),
        esp: Some(esp.to_owned()),
        weight: 100,
        daily_limit: limit,
        used_today: used,
        last_send_at: None,
        usable: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn pick(
    candidates: &[RotationCandidate],
    recipient: Option<&str>,
    rotation: RotationPolicy,
    rules: &[EspRoutingRuleRow],
    sticky: Option<MailboxId>,
    domain_used: &BTreeMap<String, i32>,
    plan_age: Duration,
    seed: &[u8],
) -> Result<MailboxId, RotationRefusal> {
    rotate(
        candidates,
        recipient,
        rotation,
        rules,
        sticky,
        domain_used,
        plan_age,
        now(),
        seed,
    )
    .map(|choice| choice.mailbox_id)
}

// ─────────────────────────────────────────────────────────────────────────────
// Provider matching
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_google_recipient_is_sent_from_a_google_mailbox() {
    let google = mailbox("google", "a.example", 50, 0);
    let microsoft = mailbox("microsoft", "b.example", 50, 0);
    let choice = rotate(
        &[google.clone(), microsoft],
        Some("google"),
        policy(),
        &[],
        None,
        &BTreeMap::new(),
        Duration::zero(),
        now(),
        b"lead-1",
    )
    .expect("a mailbox is available");
    assert_eq!(choice.mailbox_id, google.id);
    assert!(choice.provider_matched);
}

#[test]
fn a_send_waits_for_a_matching_mailbox_before_giving_up_on_the_match() {
    let google = mailbox("google", "a.example", 50, 0);
    assert_eq!(
        pick(
            &[google],
            Some("microsoft"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::minutes(10),
            b"lead-1",
        ),
        Err(RotationRefusal::AwaitingProviderMatch)
    );
}

#[test]
fn once_the_wait_expires_an_unmatched_send_beats_no_send() {
    let google = mailbox("google", "a.example", 50, 0);
    let choice = rotate(
        std::slice::from_ref(&google),
        Some("microsoft"),
        policy(),
        &[],
        None,
        &BTreeMap::new(),
        Duration::minutes(500),
        now(),
        b"lead-1",
    )
    .expect("the wait expired");
    assert_eq!(choice.mailbox_id, google.id);
    assert!(!choice.provider_matched);
}

#[test]
fn matching_off_sends_immediately_from_whatever_is_free() {
    let google = mailbox("google", "a.example", 50, 0);
    let unmatched = RotationPolicy {
        provider_matching: false,
        ..policy()
    };
    assert_eq!(
        pick(
            std::slice::from_ref(&google),
            Some("microsoft"),
            unmatched,
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Ok(google.id)
    );
}

#[test]
fn an_unknown_recipient_provider_never_counts_as_a_match() {
    // Guessing that an unknown MX is Google and routing accordingly is worse
    // than routing at random, because it looks deliberate.
    let google = mailbox("google", "a.example", 50, 0);
    assert_eq!(
        pick(
            &[google],
            None,
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::minutes(10),
            b"lead-1",
        ),
        Err(RotationRefusal::AwaitingProviderMatch)
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Ceilings
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_mailbox_at_its_daily_ceiling_is_skipped() {
    let spent = mailbox("google", "a.example", 50, 50);
    let fresh = mailbox("google", "b.example", 50, 0);
    assert_eq!(
        pick(
            &[spent, fresh.clone()],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Ok(fresh.id)
    );
}

#[test]
fn a_ceiling_lowered_below_what_is_already_sent_leaves_no_room() {
    // An operator dropping the limit from 100 to 20 after 60 sends is a real
    // thing; "none left" is the answer, not a negative headroom that ranks
    // first.
    let over = mailbox("google", "a.example", 20, 60);
    assert_eq!(over.remaining(), 0);
    assert_eq!(
        pick(
            &[over],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::AllMailboxesAtDailyLimit)
    );
}

#[test]
fn a_domain_at_its_cap_removes_every_mailbox_on_that_domain() {
    let capped = RotationPolicy {
        per_domain_daily_limit: Some(20),
        ..policy()
    };
    let a = mailbox("google", "hot.example", 50, 0);
    let b = mailbox("google", "hot.example", 50, 0);
    let elsewhere = mailbox("google", "cool.example", 50, 0);
    let mut used = BTreeMap::new();
    used.insert("hot.example".to_owned(), 20);

    assert_eq!(
        pick(
            &[a.clone(), b],
            Some("google"),
            capped,
            &[],
            None,
            &used,
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::AllDomainsAtDailyLimit),
        "both mailboxes share the spent domain"
    );
    assert_eq!(
        pick(
            &[a, elsewhere.clone()],
            Some("google"),
            capped,
            &[],
            None,
            &used,
            Duration::zero(),
            b"lead-1",
        ),
        Ok(elsewhere.id),
        "a mailbox on a different domain is still available"
    );
}

#[test]
fn the_minimum_gap_is_honoured_and_expires() {
    let mut recent = mailbox("google", "a.example", 50, 1);
    recent.last_send_at = Some(now() - Duration::seconds(30));
    assert_eq!(
        pick(
            &[recent.clone()],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::MinimumGapNotElapsed)
    );

    let mut rested = recent;
    rested.last_send_at = Some(now() - Duration::seconds(61));
    assert!(
        pick(
            &[rested],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        )
        .is_ok()
    );
}

#[test]
fn a_zero_minimum_gap_never_blocks() {
    let no_gap = RotationPolicy {
        mailbox_min_gap_seconds: 0,
        ..policy()
    };
    let mut just_sent = mailbox("google", "a.example", 50, 1);
    just_sent.last_send_at = Some(now());
    assert!(
        pick(
            &[just_sent],
            Some("google"),
            no_gap,
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        )
        .is_ok()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ESP routing rules
// ─────────────────────────────────────────────────────────────────────────────

fn rule(position: i16, from: &str, to: &str, action: &str) -> EspRoutingRuleRow {
    EspRoutingRuleRow {
        position,
        from_esp: from.to_owned(),
        to_esp: to.to_owned(),
        action: action.to_owned(),
    }
}

#[test]
fn a_deny_rule_removes_the_pairing() {
    let relay = mailbox("smtp", "a.example", 50, 0);
    assert_eq!(
        pick(
            &[relay],
            Some("google"),
            policy(),
            &[rule(1, "smtp", "google", "deny")],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::EspRoutingDenied)
    );
}

#[test]
fn the_first_matching_rule_wins() {
    // An allow ahead of a catch-all deny is the shape an operator writes when
    // they mean "only this pairing". Evaluating the deny first would send
    // nothing at all.
    let rules = vec![
        rule(1, "smtp", "google", "allow"),
        rule(2, "any", "any", "deny"),
    ];
    let relay = mailbox("smtp", "a.example", 50, 0);
    assert!(
        pick(
            std::slice::from_ref(&relay),
            Some("google"),
            policy(),
            &rules,
            None,
            &BTreeMap::new(),
            // Past the provider-matching wait. An `smtp` mailbox can never
            // match a `google` recipient, so with a fresh plan the rotation
            // would hold out for a match and refuse with `AwaitingProviderMatch`
            // before rule ordering ever decided anything. Letting the wait
            // expire leaves the routing rules as the only thing under test.
            Duration::minutes(241),
            b"lead-1",
        )
        .is_ok()
    );
    assert_eq!(
        pick(
            &[relay],
            Some("microsoft"),
            policy(),
            &rules,
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::EspRoutingDenied)
    );
}

#[test]
fn no_rules_means_everything_is_allowed() {
    let relay = mailbox("smtp", "a.example", 50, 0);
    assert!(
        pick(
            &[relay],
            Some("google"),
            RotationPolicy {
                provider_matching: false,
                ..policy()
            },
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        )
        .is_ok()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Stickiness and levelling
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_pinned_mailbox_keeps_the_conversation_with_one_person() {
    // A follow-up from a different address reads as a mailing list. That is
    // worth more than a perfectly even split.
    let pinned = mailbox("google", "a.example", 50, 40);
    let fresher = mailbox("google", "b.example", 50, 0);
    assert_eq!(
        pick(
            &[pinned.clone(), fresher],
            Some("google"),
            policy(),
            &[],
            Some(pinned.id),
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Ok(pinned.id)
    );
}

#[test]
fn a_pinned_mailbox_that_is_spent_falls_back_rather_than_stalling_the_lead() {
    let pinned = mailbox("google", "a.example", 50, 50);
    let fresher = mailbox("google", "b.example", 50, 0);
    assert_eq!(
        pick(
            &[pinned.clone(), fresher.clone()],
            Some("google"),
            policy(),
            &[],
            Some(pinned.id),
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Ok(fresher.id)
    );
}

#[test]
fn rotation_levels_load_across_mailboxes() {
    let nearly_spent = mailbox("google", "a.example", 50, 45);
    let rested = mailbox("google", "b.example", 50, 0);
    let choice = rotate(
        &[nearly_spent, rested.clone()],
        Some("google"),
        policy(),
        &[],
        None,
        &BTreeMap::new(),
        Duration::zero(),
        now(),
        b"lead-1",
    )
    .expect("both have room");
    assert_eq!(choice.mailbox_id, rested.id);
    assert_eq!(choice.remaining_after, 49);
}

#[test]
fn weight_scales_the_headroom_a_mailbox_is_ranked_by() {
    // A mailbox with twice the weight and half the headroom ranks alongside
    // one with the reverse, which is what "weight" has to mean for it to be
    // usable at all.
    let mut heavy = mailbox("google", "a.example", 50, 40); // 10 left
    heavy.weight = 400;
    let light = mailbox("google", "b.example", 50, 30); // 20 left, weight 100
    let choice = rotate(
        &[heavy.clone(), light],
        Some("google"),
        policy(),
        &[],
        None,
        &BTreeMap::new(),
        Duration::zero(),
        now(),
        b"lead-1",
    )
    .expect("both have room");
    assert_eq!(choice.mailbox_id, heavy.id, "10 × 400 beats 20 × 100");
}

#[test]
fn the_same_seed_always_reaches_the_same_mailbox() {
    // What makes a re-plan idempotent instead of a second, different send.
    let pool = vec![
        mailbox("google", "a.example", 50, 0),
        mailbox("google", "b.example", 50, 0),
        mailbox("google", "c.example", 50, 0),
    ];
    let first = pick(
        &pool,
        Some("google"),
        policy(),
        &[],
        None,
        &BTreeMap::new(),
        Duration::zero(),
        b"lead-42",
    );
    for _ in 0..25 {
        assert_eq!(
            pick(
                &pool,
                Some("google"),
                policy(),
                &[],
                None,
                &BTreeMap::new(),
                Duration::zero(),
                b"lead-42",
            ),
            first
        );
    }
}

#[test]
fn different_leads_spread_across_equal_mailboxes() {
    let pool = vec![
        mailbox("google", "a.example", 50, 0),
        mailbox("google", "b.example", 50, 0),
        mailbox("google", "c.example", 50, 0),
    ];
    let chosen: BTreeSet<MailboxId> = (0..60)
        .filter_map(|n| {
            pick(
                &pool,
                Some("google"),
                policy(),
                &[],
                None,
                &BTreeMap::new(),
                Duration::zero(),
                format!("lead-{n}").as_bytes(),
            )
            .ok()
        })
        .collect();
    assert!(
        chosen.len() > 1,
        "sixty leads across three identical mailboxes must not all land on one"
    );
}

#[test]
fn an_unusable_mailbox_is_never_chosen_and_says_so() {
    let mut disabled = mailbox("google", "a.example", 50, 0);
    disabled.usable = false;
    assert_eq!(
        pick(
            &[disabled],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::NoUsableMailbox)
    );
}

#[test]
fn an_empty_campaign_names_the_right_refusal() {
    assert_eq!(
        pick(
            &[],
            Some("google"),
            policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            b"lead-1",
        ),
        Err(RotationRefusal::NoUsableMailbox)
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Jitter
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn jitter_stays_inside_its_window() {
    for max in [0, 1, 5, 30, 120] {
        for lead in 0..200 {
            let offset = jitter(format!("send-{lead}").as_bytes(), max);
            assert!(offset >= Duration::zero());
            assert!(
                offset <= Duration::minutes(i64::from(max)),
                "{offset:?} exceeds {max} minutes"
            );
        }
    }
}

#[test]
fn jitter_is_deterministic_so_a_restart_does_not_shift_the_campaign() {
    // Random jitter re-rolled on every restart walks a whole campaign's
    // schedule forward a little each time the process bounces.
    for lead in 0..50 {
        let seed = format!("send-{lead}");
        assert_eq!(jitter(seed.as_bytes(), 15), jitter(seed.as_bytes(), 15));
    }
}

#[test]
fn jitter_actually_spreads_sends() {
    let offsets: BTreeSet<i64> = (0..500)
        .map(|n| jitter(format!("send-{n}").as_bytes(), 15).num_minutes())
        .collect();
    assert!(
        offsets.len() >= 10,
        "a jitter that returns the same minute is not jitter: {} distinct values",
        offsets.len()
    );
}

#[test]
fn zero_jitter_is_exactly_zero() {
    assert_eq!(jitter(b"send-1", 0), Duration::zero());
}
