//! Server-side entitlement enforcement, as decisions over values.
//!
//! Everything in research-pricing.md §4.8 is a rule about numbers and an
//! instant, so all of it is testable without Postgres — which is the point.
//! Enforcement that could only be checked against a live database would be
//! enforcement nobody checks.
//!
//! What this file pins down:
//!
//! - the shipped tier table against the published prices and allowances;
//! - the soft cap, the 120% hard stop, and which tiers get which;
//! - the fraud ceiling that applies even to an unlimited tier;
//! - the dunning ladder: `past_due` inside grace is a banner, past grace is
//!   read-only, and read-only never means deletion;
//! - the trial cap, which is deliberately far below the tier being trialled;
//! - the mid-cycle downgrade rule, which honours the *old* capacity;
//! - and that no tier gates a software capability.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use chrono::{DateTime, Utc};
use tp_app::entitlement::{
    Allowance, Banner, Entitlements, FRAUD_CEILING_EMAILS, HARD_STOP_PERCENT, Resolved, Status,
    TRIAL_CONTACTS, TRIAL_EMAILS, Tier, hard_stop_at,
};
use tp_app::services::billing::{BillingService, Transition};
use tp_db::repo::billing::EntitlementRow;
use tp_domain::ids::WorkspaceId;

fn at(unix: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(unix, 0).expect("a valid instant")
}

const NOW: i64 = 1_770_000_000;

fn resolved(tier: Tier, status: Status) -> Resolved {
    Resolved::from_tier(tier, status, at(NOW), None, None)
}

// ── The published table ─────────────────────────────────────────────────────

#[test]
fn the_shipped_tiers_match_the_published_pricing() {
    // $0 / $29 / $79 / $199, and the allowances beside them. These numbers are
    // on the pricing page; a divergence between the page and the enforcement
    // path is the kind of defect a customer discovers on their first invoice.
    let expected = [
        (Tier::FREE, 0, Some(1_000_u64), Some(500_u64)),
        (Tier::STARTER, 2_900, Some(25_000), Some(5_000)),
        (Tier::GROWTH, 7_900, Some(250_000), Some(50_000)),
        (Tier::SCALE, 19_900, Some(1_000_000), Some(250_000)),
    ];
    for (tier, cents, emails, contacts) in expected {
        assert_eq!(tier.monthly_cents, cents, "{} price", tier.key);
        assert_eq!(tier.emails, emails, "{} emails", tier.key);
        assert_eq!(tier.contacts, contacts, "{} contacts", tier.key);
    }
}

#[test]
fn annual_billing_is_twenty_percent_off_rounded_to_a_whole_dollar() {
    // Exactly 20% off would put Starter at $23.20 — a price nobody chose. The
    // published figures are $23/$63/$159 per month: 20% off and then rounded
    // **down** to the dollar, so the discount is never smaller than advertised.
    let published = [
        (Tier::STARTER, 2_300, 27_600),
        (Tier::GROWTH, 6_300, 75_600),
        (Tier::SCALE, 15_900, 190_800),
    ];
    for (tier, per_month, per_year) in published {
        assert_eq!(tier.annual_monthly_cents, per_month, "{}", tier.key);
        assert_eq!(tier.annual_total_cents(), per_year, "{} yearly", tier.key);

        let exact = tier
            .monthly_cents
            .saturating_mul(80)
            .checked_div(100)
            .expect("a literal divisor");
        assert!(
            tier.annual_monthly_cents <= exact,
            "{} advertises 20% off but charges more than that",
            tier.key
        );
        assert!(
            exact - tier.annual_monthly_cents < 100,
            "{} is more than a dollar off the 20% figure, which is rounding \
             turning into a different price",
            tier.key
        );
    }
}

#[test]
fn mailboxes_and_seats_are_unlimited_on_every_paid_tier() {
    // Both are category norms we chose not to charge for. If either acquires a
    // number, the comparison table on the pricing page becomes false.
    for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE, Tier::ENTERPRISE] {
        assert_eq!(tier.mailboxes, None, "{} bills mailboxes", tier.key);
        assert_eq!(tier.seats, None, "{} bills seats", tier.key);
    }
}

#[test]
fn no_tier_gates_a_software_capability() {
    // SPEC.md §7.27: tiers differ only by capacity and by things we operate.
    // Every feature key must name a service, never a product feature.
    let services = [
        "support_standard",
        "support_priority",
        "sla_contractual",
        "inbox_placement",
        "warmup_network",
        "dedicated_csm",
        "retention_12m",
        "retention_24m",
        "retention_unlimited",
    ];
    for tier in Tier::CLOUD {
        for feature in tier.features {
            assert!(
                services.contains(feature),
                "`{feature}` on `{}` reads like a product capability; the \
                 open-core boundary has moved",
                tier.key
            );
        }
    }
}

// ── The email ceiling ───────────────────────────────────────────────────────

#[test]
fn free_hard_stops_at_120_percent_because_it_sells_no_overage() {
    assert_eq!(HARD_STOP_PERCENT, 120);
    assert_eq!(Tier::FREE.overage_email_per_k_cents, None);
    assert!(Tier::FREE.hard_stops());

    let free = resolved(Tier::FREE, Status::Active);
    assert_eq!(hard_stop_at(1_000), 1_200);
    assert!(free.check_sends(1_199, 1).is_allowed());
    assert_eq!(
        free.check_sends(1_200, 1),
        Allowance::Exceeded {
            current: 1_200,
            limit: 1_200
        }
    );
}

#[test]
fn a_paid_tier_accrues_overage_instead_of_dying_at_midnight() {
    let growth = resolved(Tier::GROWTH, Status::Active);
    assert!(!growth.hard_stop);
    assert_eq!(Tier::GROWTH.overage_email_per_k_cents, Some(16));

    // Well past the 250,000 allowance and still sending.
    assert!(growth.check_sends(400_000, 1_000).is_allowed());
    assert!(
        growth.is_over_allowance(400_000),
        "the customer must be told overage is accruing, even though sending \
         continues"
    );
    assert!(
        !growth.is_over_allowance(250_000),
        "exactly at the allowance is not over it"
    );
}

#[test]
fn the_fraud_ceiling_applies_even_where_the_plan_is_unlimited() {
    assert_eq!(FRAUD_CEILING_EMAILS, 5_000_000);
    let enterprise = resolved(Tier::ENTERPRISE, Status::Active);
    assert_eq!(enterprise.limits.monthly_sends, None);
    assert!(enterprise.check_sends(4_999_999, 1).is_allowed());
    assert!(
        !enterprise.check_sends(FRAUD_CEILING_EMAILS, 1).is_allowed(),
        "an account emitting five million messages a month is a deliverability \
         emergency for every other tenant on the instance"
    );
}

#[test]
fn overage_never_costs_more_than_simply_upgrading() {
    // §2.3: each tier's overage rate is set at or just under the next tier's
    // marginal rate, so a spike is never an arbitrage in either direction.
    for (lower, upper) in [(Tier::STARTER, Tier::GROWTH), (Tier::GROWTH, Tier::SCALE)] {
        let extra_cents = i64::from(upper.monthly_cents - lower.monthly_cents);
        let extra_emails = upper
            .emails
            .expect("a sellable tier has an allowance")
            .saturating_sub(lower.emails.expect("a sellable tier has an allowance"));
        let per_thousand = extra_cents
            .saturating_mul(1_000)
            .checked_div(i64::try_from(extra_emails).unwrap_or(i64::MAX).max(1))
            .expect("a non-zero divisor");
        let overage = i64::from(
            lower
                .overage_email_per_k_cents
                .expect("a paid tier sells overage"),
        );
        assert!(
            overage <= per_thousand,
            "{} overage is {overage}c/1k but upgrading costs {per_thousand}c/1k",
            lower.key
        );
    }
}

// ── Dunning ─────────────────────────────────────────────────────────────────

#[test]
fn past_due_inside_grace_changes_nothing_but_the_banner() {
    let grace = Some(at(NOW + 86_400));
    let sub = Resolved::from_tier(Tier::GROWTH, Status::PastDue, at(NOW), grace, None);

    assert!(sub.may_write(), "a live campaign is not interrupted");
    assert!(!sub.read_only);
    assert_eq!(sub.banner, Some(Banner::PaymentFailed));
    assert_eq!(
        sub.limits,
        Tier::GROWTH.entitlements(),
        "an expired card must not shrink a running campaign's capacity — that \
         costs the customer meetings and costs us the renewal"
    );
}

#[test]
fn past_due_after_grace_is_read_only_and_never_deletion() {
    let grace = Some(at(NOW - 1));
    let sub = Resolved::from_tier(Tier::GROWTH, Status::PastDue, at(NOW), grace, None);
    assert!(sub.read_only);
    assert!(!sub.may_write());
    assert_eq!(sub.banner, Some(Banner::ReadOnly));
    assert_eq!(
        sub.limits,
        Tier::GROWTH.entitlements(),
        "read-only is about writes, not about erasing capacity; nothing is \
         deleted and exports keep working"
    );
}

#[test]
fn unpaid_canceled_and_paused_all_stop_writes() {
    for status in [Status::Unpaid, Status::Canceled, Status::Paused] {
        let sub = resolved(Tier::SCALE, status);
        assert!(!sub.may_write(), "{status:?} still permits sending");
        assert!(sub.read_only);
    }
    assert_eq!(
        resolved(Tier::SCALE, Status::Paused).banner,
        Some(Banner::DisputeSuspended),
        "a paused subscription in this category usually means a dispute, and \
         the banner should say so"
    );
}

#[test]
fn a_read_only_workspace_is_refused_sends_not_given_a_quota_number() {
    let grace = Some(at(NOW - 1));
    let sub = Resolved::from_tier(Tier::GROWTH, Status::PastDue, at(NOW), grace, None);
    assert!(!sub.check_sends(0, 1).is_allowed());
}

// ── Trials ──────────────────────────────────────────────────────────────────

#[test]
fn a_trial_is_capped_far_below_the_tier_it_trials() {
    assert_eq!(TRIAL_EMAILS, 5_000);
    assert_eq!(TRIAL_CONTACTS, 1_000);

    for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE] {
        let trial = resolved(tier, Status::Trialing);
        assert_eq!(
            trial.limits.monthly_sends,
            Some(TRIAL_EMAILS),
            "{}",
            tier.key
        );
        assert_eq!(
            trial.limits.stored_leads,
            Some(TRIAL_CONTACTS),
            "{}",
            tier.key
        );
        assert!(
            trial.hard_stop,
            "a trial that could accrue overage would be a disposable send, which \
             is exactly what cold-email tooling attracts"
        );
    }
}

#[test]
fn only_starter_and_growth_offer_a_trial() {
    // Scale hands a stranger too much capacity; Enterprise is quote-driven.
    assert_eq!(Tier::STARTER.trial_days, 14);
    assert_eq!(Tier::GROWTH.trial_days, 14);
    assert_eq!(Tier::SCALE.trial_days, 0);
    assert_eq!(Tier::ENTERPRISE.trial_days, 0);
    assert_eq!(Tier::FREE.trial_days, 0);
}

#[test]
fn a_trial_ending_within_three_days_raises_its_banner() {
    let soon = Some(at(NOW + 2 * 86_400));
    let far = Some(at(NOW + 10 * 86_400));
    assert_eq!(
        Resolved::from_tier(Tier::STARTER, Status::Trialing, at(NOW), None, soon).banner,
        Some(Banner::TrialEnding)
    );
    assert_eq!(
        Resolved::from_tier(Tier::STARTER, Status::Trialing, at(NOW), None, far).banner,
        None
    );
}

// ── Levels ──────────────────────────────────────────────────────────────────

#[test]
fn contacts_are_enforced_at_import_and_name_both_numbers() {
    let starter = resolved(Tier::STARTER, Status::Active);
    assert!(starter.check_contacts(4_500, 500).is_allowed());
    assert_eq!(
        starter.check_contacts(5_000, 1),
        Allowance::Exceeded {
            current: 5_000,
            limit: 5_000
        },
        "the 402 body has to say what the limit is and what is in use — \
         `upgrade` is not an error message"
    );
}

#[test]
fn a_bulk_import_that_would_overflow_is_refused_rather_than_wrapped() {
    let starter = resolved(Tier::STARTER, Status::Active);
    assert!(!starter.check_contacts(1, u64::MAX).is_allowed());
    assert_eq!(
        Entitlements::check(Some(10), 5, u64::MAX),
        Allowance::Exceeded {
            current: 5,
            limit: 10
        }
    );
}

// ── Proration direction ─────────────────────────────────────────────────────

#[test]
fn upgrades_are_immediate_and_downgrades_wait_for_the_period_end() {
    assert_eq!(
        BillingService::transition("starter", "growth"),
        Transition::Upgrade
    );
    assert!(Transition::Upgrade.is_immediate());
    assert_eq!(
        Transition::Upgrade.proration_behavior(),
        "create_prorations"
    );

    assert_eq!(
        BillingService::transition("scale", "starter"),
        Transition::Downgrade
    );
    assert!(!Transition::Downgrade.is_immediate());
    assert_eq!(
        Transition::Downgrade.proration_behavior(),
        "none",
        "prorating a downgrade invites refund-cycling, and a mid-cycle capacity \
         drop can put stored contacts over the new ceiling with no clean remedy"
    );
}

#[test]
fn plan_rank_makes_the_direction_decidable_without_a_hardcoded_order() {
    let mut previous = -1_i16;
    for tier in Tier::CLOUD {
        assert!(tier.rank > previous, "`{}` does not outrank", tier.key);
        previous = tier.rank;
    }
}

// ── The stored row ──────────────────────────────────────────────────────────

fn row(plan: &str, status: &str) -> EntitlementRow {
    EntitlementRow {
        workspace_id: WorkspaceId::new(),
        plan_key: plan.to_owned(),
        status: status.to_owned(),
        emails_limit: Some(25_000),
        contacts_limit: Some(5_000),
        workspaces_limit: Some(1),
        mailboxes_limit: None,
        seats_limit: None,
        features: vec!["support_standard".to_owned()],
        hard_stop: false,
        read_only: false,
        banner: None,
        effective_until: None,
        grace_until: None,
        source: "stripe".to_owned(),
        override_note: None,
        resolved_at: at(NOW),
    }
}

#[test]
fn grace_is_re_evaluated_against_now_not_against_when_the_row_was_written() {
    // The failure this guards: a row written *during* grace records
    // `read_only = false`. If resolution trusted the row, that workspace would
    // keep full capacity forever, because the webhook that would have flipped it
    // never arrives — Stripe has nothing more to say once dunning ends.
    let mut stored = row("growth", "past_due");
    stored.grace_until = Some(at(NOW + 3_600));

    assert!(BillingService::resolve_row(&stored, at(NOW)).may_write());
    assert!(!BillingService::resolve_row(&stored, at(NOW + 3_601)).may_write());
}

#[test]
fn a_mid_cycle_downgrade_honours_the_capacity_the_customer_paid_for() {
    // Stripe's portal applies a downgrade immediately. The stored row already
    // reads the smaller numbers; `effective_until` is what keeps the customer
    // whole until the period they paid for is over.
    let mut stored = row("growth", "active");
    stored.emails_limit = Some(25_000);
    stored.contacts_limit = Some(5_000);
    stored.effective_until = Some(at(NOW + 86_400));

    let during = BillingService::resolve_row(&stored, at(NOW));
    assert_eq!(during.limits.monthly_sends, Some(250_000));
    assert_eq!(during.limits.stored_leads, Some(50_000));

    let after = BillingService::resolve_row(&stored, at(NOW + 86_401));
    assert_eq!(after.limits.monthly_sends, Some(25_000));
    assert_eq!(after.limits.stored_leads, Some(5_000));
}

#[test]
fn an_operator_override_survives_resolution() {
    // An operator who raised a customer's ceiling by hand must not have it
    // silently reverted by the tier table on the next read.
    let mut stored = row("starter", "active");
    stored.emails_limit = Some(999_999);
    stored.source = "override".to_owned();
    let resolved = BillingService::resolve_row(&stored, at(NOW));
    assert_eq!(resolved.limits.monthly_sends, Some(999_999));
}

#[test]
fn an_unknown_stored_status_resolves_to_active_rather_than_locking_the_customer_out() {
    // A status this build does not know is a deployment-skew problem, not a
    // customer problem. Failing closed would suspend a paying account over a
    // string we failed to recognise.
    let stored = row("growth", "some_future_status");
    let resolved = BillingService::resolve_row(&stored, at(NOW));
    assert!(resolved.may_write());
}
