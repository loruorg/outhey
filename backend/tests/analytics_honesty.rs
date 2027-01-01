//! The honesty rules of the reporting surface, asserted rather than promised.
//!
//! The competitor's own tutorial tells the operator to paste the analytics
//! question into a chatbot. That is a reporting surface admitting it failed.
//! These tests pin the properties that make this one legible instead — with
//! every AI feature turned off, and with **no database in reach** (the pool is
//! `tp_db::connect_lazy` pointed at a port nothing listens on, SPEC.md §6).
//!
//! Each test below corresponds to a claim the product makes out loud:
//!
//! - every metric explains itself, in five fixed slots;
//! - a rate is never rendered without its denominator;
//! - a zero denominator is an absence, never a zero percent;
//! - open rate is returned but can never headline, and always says why;
//! - a benchmark is either genuinely cited with its publisher, or it is the
//!   operator's own trailing window and says so in those words;
//! - "what moved it" reconciles exactly to the headline change.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use chrono::{DateTime, NaiveDate, Utc};
use tp_app::services::analytics::{
    Badge, Baseline, Formula, METRICS, MetricSpec, MetricValue, Verdict, Window, build_metric,
    decompose, rate, spec, thousands, two_proportion_z,
};
use tp_db::repo::analytics::{Measures, SegmentMeasures};

fn day(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).expect("a valid date")
}

fn now() -> DateTime<Utc> {
    day(2026, 8, 6)
        .and_hms_opt(9, 0, 0)
        .expect("a valid time")
        .and_utc()
}

fn window() -> Window {
    Window::new(day(2026, 7, 1), day(2026, 7, 28), chrono_tz::UTC).expect("a valid window")
}

/// Build a tile the way the overview endpoint does.
fn tile(key: &str, current: &Measures, prior: &Measures) -> MetricValue {
    let metric: &'static MetricSpec = spec(key).expect("the metric is published");
    build_metric(metric, current, prior, window(), day(2026, 8, 6), 0, now())
}

fn contacted(leads: i64, replied: i64) -> Measures {
    Measures {
        leads_contacted: leads,
        leads_replied: replied,
        ..Measures::default()
    }
}

// ── slot 1: what this counts ────────────────────────────────────────────────

#[test]
fn every_metric_returns_all_five_explanation_slots() {
    let current = Measures {
        attempted: 10_000,
        accepted: 9_600,
        hard_bounce: 300,
        block: 40,
        complaint: 8,
        unsub: 60,
        opens_human: 900,
        opens_proxy: 4_200,
        opens_unclassified: 300,
        clicks: 210,
        leads_contacted: 4_000,
        leads_replied: 180,
        leads_positive: 60,
        opportunities: 12,
        opportunity_value_cents: 480_000,
        ..Measures::default()
    };
    let prior = Measures {
        attempted: 9_000,
        accepted: 8_800,
        hard_bounce: 120,
        complaint: 3,
        leads_contacted: 3_800,
        leads_replied: 200,
        ..Measures::default()
    };

    for metric in METRICS {
        let value = tile(metric.key, &current, &prior);
        let e = &value.explanation;

        // 1. What this counts, in words and in counts, plus the formula.
        assert!(
            !e.what_this_counts.is_empty(),
            "{} has no slot 1",
            metric.key
        );
        assert!(!e.formula.is_empty(), "{} has no formula", metric.key);
        assert!(
            e.definition_anchor.contains(metric.key),
            "{} does not anchor to its own definition",
            metric.key
        );

        // 2. What can distort it — every badge carries its own fixed text.
        for note in &e.what_can_distort_it {
            assert!(
                !note.explanation.is_empty(),
                "{} has a badge with no explanation",
                metric.key
            );
        }

        // 3. Compared to what.
        assert!(
            !e.compared_to_what.is_empty(),
            "{} has no slot 3",
            metric.key
        );

        // 4. What moved it — available for every rate.
        assert_eq!(
            e.what_moved_it_available,
            metric.formula == Formula::Rate,
            "{} disagrees about whether it can be decomposed",
            metric.key
        );

        // 5. What to do — zero rows is valid, and then it says so.
        assert!(
            !e.what_to_do.is_empty() || e.nothing_to_do.is_some(),
            "{} offers neither an action nor the nothing-to-do sentence",
            metric.key
        );

        // And the number itself is never naked.
        assert!(!value.formatted.is_empty(), "{}", metric.key);
        assert!(
            !value.definition_hash.is_empty(),
            "{} has no definition hash",
            metric.key
        );
        assert_eq!(value.definition_hash.len(), 64, "{}", metric.key);
    }
}

#[test]
fn a_rate_is_never_rendered_without_its_denominator() {
    let value = tile("reply_rate", &contacted(4_180, 142), &Measures::default());
    assert_eq!(value.formatted, "3.40% · 142 of 4,180");
    assert_eq!(value.numerator, 142);
    assert_eq!(value.denominator, 4_180);
    assert!(!value.numerator_label.is_empty());
    assert!(!value.denominator_label.is_empty());
}

#[test]
fn a_zero_denominator_is_an_absence_and_never_a_zero_percent() {
    for key in [
        "reply_rate",
        "positive_reply_rate",
        "bounce_rate",
        "complaint_rate",
        "opportunity_rate",
        "delivery_rate",
        "unsubscribe_rate",
        "open_rate",
    ] {
        let value = tile(key, &Measures::default(), &Measures::default());
        assert_eq!(value.value, None, "{key} rendered a value out of nothing");
        assert_eq!(value.verdict, Verdict::NotReadable, "{key}");
        assert!(
            value.verdict_reason.contains("absence") || value.verdict_reason.contains("nothing"),
            "{key} must say it has no data rather than implying a zero: {}",
            value.verdict_reason
        );
    }
}

// ── open rate ───────────────────────────────────────────────────────────────

#[test]
fn open_rate_is_returned_with_an_explicit_unreliability_flag() {
    let current = Measures {
        accepted: 10_000,
        opens_human: 400,
        opens_proxy: 5_800,
        opens_unclassified: 300,
        ..Measures::default()
    };
    let value = tile("open_rate", &current, &Measures::default());

    assert_eq!(value.reliability, "low");
    assert!(!value.headline_allowed);
    assert!(
        value.badges.contains(&Badge::ProxyInflated),
        "open rate must always carry the proxy-inflation badge"
    );

    let note = value
        .explanation
        .what_can_distort_it
        .iter()
        .find(|note| note.badge == Badge::ProxyInflated)
        .expect("the badge carries its explanation");
    assert!(note.explanation.contains("Mail Privacy Protection"));
    assert!(note.explanation.contains("proxy"));

    // The numerator is the whole open population, and the split that shows how
    // much of it is machinery is present in the measures the response carries.
    assert_eq!(value.numerator, 6_500);
    assert_eq!(current.opens_total(), 6_500);
}

#[test]
fn open_rate_can_never_lead_a_response_ordering() {
    let mut ordered: Vec<&MetricSpec> = METRICS.iter().collect();
    ordered.sort_by_key(|metric| u8::from(!metric.headline_allowed));
    assert_eq!(
        ordered.last().map(|metric| metric.key),
        Some("open_rate"),
        "open rate must sort last however good it looks"
    );
    assert_eq!(
        METRICS
            .iter()
            .filter(|metric| !metric.headline_allowed)
            .count(),
        1,
        "exactly one metric is barred from headlining, and it is open rate"
    );
}

// ── benchmarks ──────────────────────────────────────────────────────────────

#[test]
fn a_benchmark_is_either_cited_with_its_publisher_or_it_is_your_own_trend() {
    for metric in METRICS {
        if let Some(cited) = metric.cited {
            assert!(
                !cited.source.is_empty(),
                "{} cites a range but names no publisher",
                metric.key
            );
            assert!(
                !cited.statement.is_empty(),
                "{} cites a range with no statement",
                metric.key
            );
        } else {
            // No cited range means the tile must fall back to the operator's
            // own window and say so in those words.
            let value = tile(metric.key, &contacted(5_000, 200), &contacted(5_000, 250));
            if metric.formula == Formula::Rate {
                assert!(
                    matches!(
                        value.baseline,
                        Baseline::OwnTrailing { .. } | Baseline::None { .. }
                    ),
                    "{} invented a baseline",
                    metric.key
                );
            }
        }
    }
}

#[test]
fn an_uncited_metric_says_your_baseline_not_an_industry_benchmark_verbatim() {
    let value = tile("reply_rate", &contacted(5_000, 200), &contacted(5_000, 250));
    assert!(
        value
            .explanation
            .compared_to_what
            .contains("not an industry benchmark"),
        "slot 3 was: {}",
        value.explanation.compared_to_what
    );
}

#[test]
fn only_the_provider_complaint_ceiling_ships_as_a_cited_benchmark() {
    // If this list grows, somebody invented a benchmark. Growing it requires a
    // real publisher and a real published figure, and changing this assertion.
    let cited: Vec<&str> = METRICS
        .iter()
        .filter(|metric| metric.cited.is_some())
        .map(|metric| metric.key)
        .collect();
    assert_eq!(cited, vec!["complaint_rate"]);
}

#[test]
fn the_complaint_verdict_acts_below_the_published_ceiling_not_at_it() {
    let at = |complaints: i64| {
        tile(
            "complaint_rate",
            &Measures {
                accepted: 100_000,
                complaint: complaints,
                ..Measures::default()
            },
            &Measures::default(),
        )
        .verdict
    };
    assert_eq!(at(50), Verdict::Healthy); // 0.05%
    assert_eq!(at(150), Verdict::Watch); // 0.15% — past the target
    assert_eq!(at(300), Verdict::Acting); // 0.30% — at the ceiling
    assert_eq!(at(900), Verdict::Acting); // 0.90%
}

// ── sample gates and significance ───────────────────────────────────────────

#[test]
fn a_move_on_too_little_data_is_never_called_a_change() {
    let value = tile("reply_rate", &contacted(10, 5), &contacted(10, 1));
    let delta = value.delta.expect("both windows have a rate");
    assert!(!delta.significant);
    assert!(
        delta.verdict.contains("Not enough data"),
        "the verdict must be spelled out in words: {}",
        delta.verdict
    );
    assert_eq!(value.verdict, Verdict::NotReadable);
    assert!(value.badges.contains(&Badge::LowN));
}

#[test]
fn a_real_move_on_real_volume_is_called_a_change_and_named_by_direction() {
    let value = tile("reply_rate", &contacted(5_000, 150), &contacted(5_000, 300));
    let delta = value.delta.expect("both windows have a rate");
    assert!(delta.significant, "z was {}", delta.z);
    assert!(delta.absolute < 0.0);
    assert!(
        delta.verdict.contains("wrong direction"),
        "reply rate falling is the wrong direction: {}",
        delta.verdict
    );
    assert_eq!(value.verdict, Verdict::Watch);
}

#[test]
fn the_significance_test_refuses_to_answer_without_a_sample() {
    assert!(two_proportion_z(5, 0, 5, 100).is_none());
    assert!(two_proportion_z(5, 100, 5, 0).is_none());
    // Two identical proportions cannot be a significant change.
    let z = two_proportion_z(50, 1_000, 50, 1_000).expect("both samples exist");
    assert!(z.abs() < 1e-9, "z was {z}");
}

// ── decomposition ───────────────────────────────────────────────────────────

fn segment(id: u128, replied: i64, contacted_leads: i64) -> SegmentMeasures {
    SegmentMeasures {
        segment_id: uuid::Uuid::from_u128(id),
        segment_index: -1,
        measures: contacted(contacted_leads, replied),
    }
}

#[test]
fn what_moved_it_reconciles_exactly_to_the_headline_change() {
    let metric = spec("reply_rate").expect("published");
    let current = vec![
        segment(1, 90, 3_000),
        segment(2, 60, 2_500),
        segment(3, 20, 1_500),
    ];
    let prior = vec![
        segment(1, 150, 3_000),
        segment(2, 55, 2_000),
        segment(3, 30, 2_000),
    ];

    let result = decompose(metric, &current, &prior);
    assert!(
        result.reconciles,
        "delta {} but contributions summed to {}",
        result.total_delta, result.reconciled_total
    );
    assert!(
        result
            .reconciliation_note
            .contains("Nothing is unaccounted"),
        "{}",
        result.reconciliation_note
    );

    // Every row splits its contribution into a rate effect and a mix effect,
    // and the two add to the contribution.
    for mover in &result.movers {
        assert!(
            (mover.rate_effect + mover.mix_effect - mover.contribution).abs() < 1e-12,
            "row {:?} does not split cleanly",
            mover.segment_id
        );
    }
}

#[test]
fn a_segment_present_in_only_one_window_still_reconciles() {
    let metric = spec("reply_rate").expect("published");
    let current = vec![segment(1, 80, 2_000), segment(2, 40, 2_000)];
    let prior = vec![segment(1, 120, 2_000)];
    let result = decompose(metric, &current, &prior);
    assert!(result.reconciles);
}

#[test]
fn the_movers_ranking_is_by_absolute_contribution() {
    let metric = spec("reply_rate").expect("published");
    let current = vec![
        segment(1, 10, 2_000),
        segment(2, 210, 2_000),
        segment(3, 100, 2_000),
    ];
    let prior = vec![
        segment(1, 100, 2_000),
        segment(2, 100, 2_000),
        segment(3, 100, 2_000),
    ];
    let result = decompose(metric, &current, &prior);
    let named: Vec<_> = result
        .movers
        .iter()
        .filter(|mover| mover.segment_id.is_some())
        .collect();
    assert!(named.len() >= 2);
    for pair in named.windows(2) {
        assert!(
            pair[0].contribution.abs() >= pair[1].contribution.abs(),
            "movers are not sorted by |contribution|"
        );
    }
}

// ── formatting and small helpers ────────────────────────────────────────────

#[test]
fn counts_are_grouped_for_a_human_and_negatives_survive() {
    assert_eq!(thousands(0), "0");
    assert_eq!(thousands(999), "999");
    assert_eq!(thousands(1_000), "1,000");
    assert_eq!(thousands(10_000), "10,000");
    assert_eq!(thousands(100_000), "100,000");
    assert_eq!(thousands(1_234_567), "1,234,567");
    assert_eq!(thousands(-1_234_567), "-1,234,567");
}

#[test]
fn a_rate_helper_refuses_to_divide_by_nothing() {
    assert_eq!(rate(0, 0), None);
    assert_eq!(rate(10, 0), None);
    assert_eq!(rate(10, -1), None);
    assert_eq!(rate(1, 2), Some(0.5));
}

#[test]
fn bounce_rate_excludes_soft_bounces_by_construction() {
    let value = tile(
        "bounce_rate",
        &Measures {
            attempted: 10_000,
            hard_bounce: 100,
            soft_bounce: 5_000,
            block: 20,
            ..Measures::default()
        },
        &Measures::default(),
    );
    // 120 of 10,000, not 5,120 of 10,000. A soft bounce that later delivers is
    // not a failure, and counting it as one makes the number permanently wrong.
    assert_eq!(value.numerator, 120);
    assert_eq!(value.formatted, "1.20% · 120 of 10,000");
}

#[test]
fn a_healthy_metric_offers_nothing_to_do_and_says_that_in_words() {
    let steady = contacted(5_000, 250);
    let value = tile("reply_rate", &steady, &steady);
    assert_eq!(value.verdict, Verdict::Healthy);
    assert!(value.explanation.what_to_do.is_empty());
    let sentence = value
        .explanation
        .nothing_to_do
        .expect("zero actions is a valid state and must say so");
    assert!(sentence.contains("Nothing to change"));
}

#[test]
fn an_automatic_remedy_is_offered_only_for_reputation_metrics() {
    // Auto-pause protects reputation, never performance. The action table has
    // to obey the same rule, or the UI offers to pause a campaign because its
    // reply rate dipped.
    for metric in METRICS {
        let remedies: Vec<&str> = metric
            .actions
            .iter()
            .filter(|action| action.is_remedy)
            .map(|action| action.key)
            .collect();
        if !remedies.is_empty() {
            assert!(
                matches!(
                    metric.key,
                    "bounce_rate" | "complaint_rate" | "delivery_rate"
                ),
                "{} offers a remedy but is a performance metric: {remedies:?}",
                metric.key
            );
        }
    }
}

#[test]
fn the_definition_hash_moves_when_the_definition_moves_and_not_when_the_words_do() {
    let metric = spec("bounce_rate").expect("published");
    let base = metric.definition();
    assert_eq!(base.hash(), metric.definition().hash());

    let mut retitled = base.clone();
    retitled.title = "Bounces";
    assert_eq!(
        base.hash(),
        retitled.hash(),
        "a copy edit must not invalidate every saved view"
    );

    let mut redefined = base.clone();
    redefined.numerator = "hard bounces only";
    assert_ne!(
        base.hash(),
        redefined.hash(),
        "changing what the numerator counts must change the hash"
    );
}

#[test]
fn the_metric_keys_are_unique_and_stable() {
    let mut seen = std::collections::BTreeSet::new();
    for metric in METRICS {
        assert!(
            seen.insert(metric.key),
            "duplicate metric key {}",
            metric.key
        );
    }
    // The honest set the brief names, all present.
    for required in [
        "reply_rate",
        "positive_reply_rate",
        "bounce_rate",
        "complaint_rate",
        "opportunity_rate",
        "open_rate",
    ] {
        assert!(seen.contains(required), "{required} is not published");
    }
}
