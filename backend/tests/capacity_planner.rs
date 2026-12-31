//! The capacity planner's arithmetic, and the honesty rules it is bound by.
//!
//! Every assertion here runs without a database. That is the point of putting
//! the arithmetic in `tp-domain`: "a target no estate can reach" is a test with
//! a literal answer, not a fixture with a hope attached.
//!
//! The second half of this file is the part that matters most. `PRODUCT.md` and
//! `docs/spec/design-ux-flows.md` §2.2.2 both say the planner's numbers are
//! conventions rather than measurements, and a planner that quotes an invented
//! deliverability figure is worse than no planner at all. These tests assert
//! that no string this module can emit contains a rate, a benchmark, or a
//! claim about where mail lands.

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

use chrono::NaiveDate;
use tp_domain::capacity::{
    BPS_ONE, DEFAULT_MAILBOXES_PER_DOMAIN, DEFAULT_PER_MAILBOX_DAILY_CEILING, DEFAULT_RAMP_START,
    DEFAULT_RAMP_STEP, MAILBOXES_PER_DOMAIN_COPY, MailboxOrigin, NO_PRICES_COPY, OperatorPrices,
    OwnedEstate, PlannedMailbox, PlannerPolicy, PlannerWarning, PolicySource, RampShape,
    bps_from_multiplier, cost_estimate, domains_for_mailboxes, mailboxes_for_shortfall,
    place_new_mailboxes, plan_from_estate, plan_from_target, project, summarise,
};
use tp_domain::schedule::window::DaySet;

/// A Monday, so the weekday arithmetic is legible.
fn monday() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 8, 3).expect("a valid date")
}

/// A connected mailbox on a real ramp, as the service builds one from rows.
fn connected(key: &str, domain: Option<&str>, ceiling: u32, accrued: u32) -> PlannedMailbox {
    PlannedMailbox {
        key: key.to_owned(),
        domain: domain.map(str::to_owned),
        ramp: RampShape {
            start: 5,
            step: 3,
            ceiling,
        },
        accrued_ramp_days: accrued,
        penalty_bps: BPS_ONE,
        warmup_reserved_daily: 0,
        available_from_day: 0,
        origin: MailboxOrigin::Connected,
    }
}

/// `n` fully-ramped mailboxes spread over `domains` domains.
fn estate_of(count: u32, domains: u32, ceiling: u32) -> (Vec<PlannedMailbox>, OwnedEstate) {
    let mailboxes: Vec<PlannedMailbox> = (0..count)
        .map(|index| {
            let domain = index.checked_rem(domains.max(1)).unwrap_or(0);
            connected(
                &format!("m{index}"),
                Some(&format!("d{domain}.example")),
                ceiling,
                500,
            )
        })
        .collect();
    let summary = summarise(&mailboxes);
    (mailboxes, summary)
}

// ═════════════════════════════════════════════════════════════════════════════
// The headline: the arithmetic the competitor makes you do in your head
// ═════════════════════════════════════════════════════════════════════════════

/// The tutorial sentence, done by the product.
///
/// *"Five mailboxes per domain, thirty a day each, so five domains is 750 a
/// day."* Given the target instead, the planner returns the mailboxes and the
/// domains — with `mailboxes_per_domain` set to the competitor's own 5, which is
/// an input here rather than a belief.
#[test]
fn a_target_becomes_a_mailbox_and_domain_count() {
    let policy = PlannerPolicy {
        mailboxes_per_domain: 5,
        ..PlannerPolicy::default()
    };
    let plan = plan_from_target(
        &[],
        OwnedEstate::default(),
        750,
        &policy,
        &OperatorPrices::default(),
        monday(),
    )
    .expect("the policy is valid");

    let requirement = plan
        .requirement
        .expect("a target plan states a requirement");
    assert_eq!(requirement.mailboxes_to_add, 25, "750 ÷ 30");
    assert_eq!(requirement.domains_to_add, 5, "25 ÷ 5");
    assert_eq!(requirement.mailboxes_total, 25);
    assert_eq!(requirement.domains_total, 5);
    // And unlike the tutorial, there is a date attached.
    assert!(
        plan.curve.target_reached_on.is_some(),
        "a plan that adds enough mailboxes reaches the target inside the horizon"
    );
}

/// The same target under the project's own more cautious default.
#[test]
fn the_shipped_default_is_three_per_domain_and_it_changes_the_answer() {
    let plan = plan_from_target(
        &[],
        OwnedEstate::default(),
        750,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("the policy is valid");
    let requirement = plan.requirement.expect("a requirement");
    assert_eq!(requirement.mailboxes_to_add, 25);
    // ceil(25 ÷ 3) = 9, not 5. The number moves because the input moved, which
    // is exactly what an editable convention is supposed to do.
    assert_eq!(requirement.domains_to_add, 9);
    assert_eq!(DEFAULT_MAILBOXES_PER_DOMAIN, 3);
    assert_eq!(DEFAULT_PER_MAILBOX_DAILY_CEILING, 30);
    assert_eq!(DEFAULT_RAMP_START, 5);
    assert_eq!(DEFAULT_RAMP_STEP, 3);
}

/// The curve is a ramp, not a step: capacity climbs, and the crossing date is
/// later than "the day the mailboxes exist".
#[test]
fn the_target_date_accounts_for_the_ramp_rather_than_assuming_full_allowance() {
    let plan = plan_from_target(
        &[],
        OwnedEstate::default(),
        750,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let reached = plan.curve.target_reached_on.expect("a date");
    assert!(
        reached > monday(),
        "25 fresh mailboxes start at 5/day each — 125, not 750 — so the date is not today"
    );
    // Day one is 25 × 5 = 125.
    assert_eq!(plan.curve.points[0].daily_capacity, 125);
    assert_eq!(plan.curve.plateau_daily_capacity, 750);
}

// ═════════════════════════════════════════════════════════════════════════════
// Plan from an estate
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn an_estate_reports_a_ceiling_it_actually_has() {
    let (mailboxes, estate) = estate_of(6, 2, 30);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(plan.estate_today_daily_capacity, 180, "6 × 30");
    assert_eq!(plan.estate_plateau_daily_capacity, 180);
    assert!(plan.requirement.is_none(), "estate mode asserts no target");
    assert!(plan.placement.is_none(), "estate mode proposes nothing");
}

#[test]
fn what_adding_more_would_buy_is_a_gain_a_domain_count_and_a_date() {
    let (mailboxes, estate) = estate_of(6, 2, 30);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        Some(9),
        Some(450),
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let what_if = plan.what_if.expect("a what-if was asked for");
    assert_eq!(what_if.add_mailboxes, 9);
    assert_eq!(what_if.plateau_daily_capacity, 450, "15 × 30");
    assert_eq!(what_if.plateau_daily_gain, 270);
    assert!(what_if.target_reached_on.is_some());
    // The estate on its own never gets there, and says so.
    assert_eq!(plan.curve.target_reached_on, None);
}

/// A mailbox's *own* configured limit is used, never the policy figure.
#[test]
fn a_connected_mailbox_is_projected_on_its_own_limit_not_the_policy_default() {
    // Two mailboxes whose real ceilings are 12 and 200 — neither is 30.
    let mailboxes = vec![
        connected("small", Some("a.example"), 12, 500),
        connected("large", Some("b.example"), 200, 500),
    ];
    let estate = summarise(&mailboxes);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(
        plan.estate_plateau_daily_capacity, 212,
        "12 + 200 — the planner's own 30/day never enters the sum"
    );
}

/// A throttled mailbox contributes less, and the penalty is read, not guessed.
#[test]
fn a_penalty_multiplier_lowers_the_ceiling_and_never_raises_it() {
    let mut throttled = connected("throttled", Some("a.example"), 30, 500);
    throttled.penalty_bps = bps_from_multiplier(0.5);
    let mut bonused = connected("bonused", Some("b.example"), 30, 500);
    bonused.penalty_bps = bps_from_multiplier(2.0);
    let mailboxes = vec![throttled, bonused];
    let estate = summarise(&mailboxes);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(
        plan.estate_plateau_daily_capacity, 45,
        "15 from the halved mailbox and 30 from the other — a multiplier above 1.0 is not a bonus"
    );
}

/// Warmup is reserved off the top, so the planner cannot promise it away.
#[test]
fn a_warmup_reservation_lowers_the_campaign_ceiling_the_planner_quotes() {
    let mut mailboxes = estate_of(4, 2, 30).0;
    for mailbox in &mut mailboxes {
        mailbox.warmup_reserved_daily = 8;
    }
    let estate = summarise(&mailboxes);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(
        plan.estate_plateau_daily_capacity, 88,
        "4 × (30 − 8): a plan that quoted 120 would be a number the send path refuses to honour"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// The edge cases the brief names
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn zero_mailboxes_reports_zero_and_a_warning_rather_than_a_date() {
    let plan = plan_from_estate(
        &[],
        OwnedEstate::default(),
        None,
        Some(750),
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(plan.estate_today_daily_capacity, 0);
    assert_eq!(plan.estate_plateau_date, None);
    assert_eq!(plan.curve.target_reached_on, None);
    assert!(has(&plan.warnings, "no_sendable_mailboxes"));
    assert!(has(&plan.warnings, "target_not_reached_in_horizon"));
}

#[test]
fn a_target_below_one_days_capacity_asks_for_nothing_and_dates_it_today() {
    let (mailboxes, estate) = estate_of(6, 2, 30);
    let plan = plan_from_target(
        &mailboxes,
        estate,
        100,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let requirement = plan.requirement.expect("a requirement");
    assert_eq!(requirement.shortfall_daily, 0);
    assert_eq!(requirement.mailboxes_to_add, 0);
    assert_eq!(requirement.domains_to_add, 0);
    assert_eq!(plan.curve.target_reached_on, Some(monday()));
    assert!(has(&plan.warnings, "target_below_todays_capacity"));
}

#[test]
fn a_target_no_estate_can_reach_says_so_and_offers_no_date() {
    let (mailboxes, estate) = estate_of(4, 2, 30);
    let policy = PlannerPolicy {
        // The operator has told us they will run no more than four mailboxes.
        max_mailboxes: Some(4),
        ..PlannerPolicy::default()
    };
    let plan = plan_from_target(
        &mailboxes,
        estate,
        5_000,
        &policy,
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let requirement = plan.requirement.expect("a requirement");
    assert!(requirement.capped_by_max_mailboxes);
    assert_eq!(requirement.mailboxes_to_add, 0);
    assert_eq!(plan.curve.target_reached_on, None, "no date is fabricated");
    assert_eq!(plan.curve.plateau_daily_capacity, 120);
    assert!(has(&plan.warnings, "target_unreachable_under_mailbox_cap"));
    // And it refuses the one lever that would change the number without
    // changing the estate.
    assert!(has(&plan.warnings, "target_exceeds_per_mailbox_ceiling"));
    let message = message_of(&plan.warnings, "target_exceeds_per_mailbox_ceiling");
    assert!(
        message.contains("will not solve this by raising the per-mailbox ceiling"),
        "the refusal is stated, not implied: {message}"
    );
}

#[test]
fn a_target_that_needs_longer_than_the_horizon_reports_the_horizon_not_a_date() {
    let policy = PlannerPolicy {
        // One week is not long enough for a fresh estate to ramp to 750: six
        // sending days puts a 5/+3 ramp at 20/day, so 25 mailboxes reach 500.
        horizon_days: 7,
        ..PlannerPolicy::default()
    };
    let plan = plan_from_target(
        &[],
        OwnedEstate::default(),
        750,
        &policy,
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(plan.curve.target_reached_on, None);
    assert_eq!(plan.curve.horizon_days, 7);
    assert_eq!(plan.curve.plateau_daily_capacity, 500);
    let message = message_of(&plan.warnings, "target_not_reached_in_horizon");
    assert!(
        message.contains("7 days"),
        "the horizon is named: {message}"
    );
}

#[test]
fn a_divisor_of_zero_is_refused_rather_than_divided_by() {
    assert!(mailboxes_for_shortfall(100, 0).is_err());
    assert!(domains_for_mailboxes(100, 0).is_err());
    for policy in [
        PlannerPolicy {
            per_mailbox_daily_ceiling: 0,
            ..PlannerPolicy::default()
        },
        PlannerPolicy {
            mailboxes_per_domain: 0,
            ..PlannerPolicy::default()
        },
        PlannerPolicy {
            horizon_days: 0,
            ..PlannerPolicy::default()
        },
        PlannerPolicy {
            per_domain_daily_ceiling: Some(0),
            ..PlannerPolicy::default()
        },
    ] {
        assert!(policy.validate().is_err(), "{policy:?} must be refused");
        assert!(
            plan_from_estate(
                &[],
                OwnedEstate::default(),
                None,
                None,
                &policy,
                &OperatorPrices::default(),
                monday(),
            )
            .is_err()
        );
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Ramp accrual and the calendar
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn ramp_days_accrue_only_on_sending_days() {
    let mailboxes = vec![connected("a", Some("a.example"), 30, 0)];
    let five_day = project(&mailboxes, &PlannerPolicy::default(), monday(), None).expect("valid");
    let seven_day = project(
        &mailboxes,
        &PlannerPolicy {
            sending_days: DaySet::all(),
            ..PlannerPolicy::default()
        },
        monday(),
        None,
    )
    .expect("valid");

    let five_plateau = five_day.plateau_date.expect("a plateau date");
    let seven_plateau = seven_day.plateau_date.expect("a plateau date");
    assert!(
        seven_plateau < five_plateau,
        "a seven-day week reaches full allowance sooner: {seven_plateau} vs {five_plateau}"
    );
    // The weekend carries nothing.
    assert!(!five_day.points[5].sending_day);
    assert_eq!(five_day.points[5].daily_capacity, 0);
}

#[test]
fn a_lead_time_delays_the_new_mailboxes_and_the_date_with_them() {
    let immediate = plan_from_target(
        &[],
        OwnedEstate::default(),
        300,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let delayed = plan_from_target(
        &[],
        OwnedEstate::default(),
        300,
        &PlannerPolicy {
            new_mailbox_lead_time_days: 21,
            ..PlannerPolicy::default()
        },
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert!(
        delayed.curve.target_reached_on > immediate.curve.target_reached_on,
        "provisioning time moves the date"
    );
}

#[test]
fn a_per_domain_ceiling_forces_more_domains_and_reports_what_it_withholds() {
    let policy = PlannerPolicy {
        per_domain_daily_ceiling: Some(60),
        ..PlannerPolicy::default()
    };
    let placement =
        place_new_mailboxes(&[], 25, Some(750), &policy, 0).expect("the placement is computable");
    assert!(
        placement.new_domains >= 13,
        "750 ÷ 60 needs at least 13 domains, got {}",
        placement.new_domains
    );

    // And when an estate is already packed under a ceiling, the withholding is
    // named rather than silently subtracted.
    let (mailboxes, estate) = estate_of(6, 1, 30);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy {
            per_domain_daily_ceiling: Some(60),
            ..PlannerPolicy::default()
        },
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert_eq!(
        plan.estate_plateau_daily_capacity, 60,
        "6 × 30 capped to 60"
    );
    assert!(has(&plan.warnings, "domain_ceiling_withholding_volume"));
}

#[test]
fn every_mailbox_on_one_domain_is_raised_as_a_warning() {
    let (mailboxes, estate) = estate_of(8, 1, 30);
    let plan = plan_from_estate(
        &mailboxes,
        estate,
        None,
        None,
        &PlannerPolicy::default(),
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    assert!(has(&plan.warnings, "all_mailboxes_on_one_domain"));
}

#[test]
fn more_than_five_mailboxes_per_domain_is_warned_with_the_convention_quoted() {
    let plan = plan_from_estate(
        &[],
        OwnedEstate::default(),
        None,
        None,
        &PlannerPolicy {
            mailboxes_per_domain: 8,
            ..PlannerPolicy::default()
        },
        &OperatorPrices::default(),
        monday(),
    )
    .expect("valid");
    let message = message_of(&plan.warnings, "mailboxes_per_domain_above_convention");
    assert!(
        message.contains("conventions, not measurements"),
        "the warning carries the load-bearing sentence: {message}"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Money — the operator's own numbers or none at all
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn no_price_means_no_figure_and_a_sentence_saying_why() {
    let cost = cost_estimate(21, 9, &OperatorPrices::default());
    assert_eq!(cost.total_minor_per_month, None);
    assert!(
        NO_PRICES_COPY.contains("we do not resell seats and have no price of our own"),
        "the reason is the one the specification wrote"
    );
}

#[test]
fn a_priced_plan_uses_only_the_numbers_the_operator_entered() {
    let cost = cost_estimate(
        21,
        9,
        &OperatorPrices {
            seat_minor_per_month: Some(400),
            domain_minor_per_year: Some(1_500),
        },
    );
    assert_eq!(cost.seats_minor_per_month, Some(8_400), "21 × 400");
    assert_eq!(cost.domains_minor_per_month, Some(1_125), "9 × 1500 ÷ 12");
    assert_eq!(cost.total_minor_per_month, Some(9_525));
}

// ═════════════════════════════════════════════════════════════════════════════
// The honesty contract
// ═════════════════════════════════════════════════════════════════════════════

/// Words that would turn a planner into a claim we cannot support.
///
/// `PRODUCT.md` forbids stating a rate, a benchmark or a placement figure as
/// ours. This planner has none, so no string it can emit may imply one.
const FORBIDDEN: [&str; 14] = [
    "deliverability rate",
    "inbox rate",
    "inbox placement rate",
    "open rate",
    "reply rate",
    "bounce rate",
    "spam rate",
    "industry average",
    "industry standard",
    "best practice",
    "proven",
    "guarantee",
    "optimal",
    "recommended by",
];

/// Every warning message the planner can produce.
fn every_warning() -> Vec<PlannerWarning> {
    vec![
        PlannerWarning::NoSendableMailboxes,
        PlannerWarning::NoSendingDays,
        PlannerWarning::TargetBelowTodaysCapacity {
            target_daily_sends: 100,
            today_daily_capacity: 180,
        },
        PlannerWarning::TargetExceedsPerMailboxCeiling {
            target_daily_sends: 5_000,
            mailboxes: 4,
            per_mailbox_daily_ceiling: 30,
        },
        PlannerWarning::TargetNotReachedInHorizon {
            target_daily_sends: 750,
            plateau_daily_capacity: 180,
            horizon_days: 120,
        },
        PlannerWarning::TargetUnreachableUnderMailboxCap {
            target_daily_sends: 5_000,
            max_mailboxes: 4,
            best_daily_capacity: 120,
        },
        PlannerWarning::MailboxesPerDomainAboveConvention { value: 8 },
        PlannerWarning::AllMailboxesOnOneDomain { mailboxes: 8 },
        PlannerWarning::MailboxesWithoutDomain { mailboxes: 2 },
        PlannerWarning::RampStartExceedsDomainCeiling {
            first_day_total: 15,
            per_domain_daily_ceiling: 10,
        },
        PlannerWarning::DomainCeilingWithholdingVolume {
            withheld_daily: 120,
        },
    ]
}

#[test]
fn no_planner_string_states_a_rate_or_a_benchmark() {
    let mut strings: Vec<String> = every_warning()
        .iter()
        .map(PlannerWarning::message)
        .collect();
    strings.push(MAILBOXES_PER_DOMAIN_COPY.to_owned());
    strings.push(NO_PRICES_COPY.to_owned());

    for text in &strings {
        let lower = text.to_lowercase();
        for word in FORBIDDEN {
            assert!(
                !lower.contains(word),
                "a planner string claims '{word}', which this project has not measured: {text}"
            );
        }
        assert!(
            !lower.contains('%'),
            "a planner string carries a percentage: {text}"
        );
    }
}

#[test]
fn every_warning_has_a_stable_code_and_a_non_empty_message() {
    let mut seen: Vec<&'static str> = Vec::new();
    for warning in every_warning() {
        let code = warning.code();
        assert!(!code.is_empty());
        assert!(!warning.message().is_empty());
        assert!(
            !seen.contains(&code),
            "two warnings share the code {code}, so a client cannot branch on it"
        );
        seen.push(code);
    }
}

#[test]
fn the_mailboxes_per_domain_copy_is_the_specification_sentence_verbatim() {
    // design-ux-flows.md §2.2.2 quotes this as load-bearing under principle 5.
    // Paraphrasing it would turn a stated convention into an implied finding.
    assert!(MAILBOXES_PER_DOMAIN_COPY.contains("We default to 3."));
    assert!(MAILBOXES_PER_DOMAIN_COPY.contains("Some teams use 5."));
    assert!(MAILBOXES_PER_DOMAIN_COPY.contains("Both are conventions, not measurements"));
    assert!(MAILBOXES_PER_DOMAIN_COPY.contains("set the number you can justify"));
}

#[test]
fn the_policy_sources_cover_read_chosen_and_assumed() {
    assert_eq!(PolicySource::Observed.as_str(), "observed");
    assert_eq!(PolicySource::Operator.as_str(), "operator");
    assert_eq!(PolicySource::PolicyDefault.as_str(), "policy_default");
}

// ── helpers ─────────────────────────────────────────────────────────────────

fn has(warnings: &[PlannerWarning], code: &str) -> bool {
    warnings.iter().any(|warning| warning.code() == code)
}

fn message_of(warnings: &[PlannerWarning], code: &str) -> String {
    warnings
        .iter()
        .find(|warning| warning.code() == code)
        .unwrap_or_else(|| panic!("no warning with code {code}; got {warnings:?}"))
        .message()
}
