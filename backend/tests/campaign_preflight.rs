//! Pre-flight clearance: the checks, their severities, and the forecast.
//!
//! The evaluation is a pure function of a gathered snapshot, so every one of
//! these findings is assertable without a database. That separation is
//! deliberate: the gather has no decisions in it and the decisions have no I/O
//! in them, which is what makes "this campaign would have sent 5,160 messages
//! with a hole where the company name goes" a test rather than a hope.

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

use std::collections::BTreeSet;

use chrono::{DateTime, NaiveTime, Utc};
use tp_app::services::campaign::{
    AudienceSample, ClearanceInputs, DmarcReadiness, MailboxReadiness, SampleLead, Schedule,
    SendWindow, daily_capacity, evaluate_clearance, parse_tz,
};
use tp_db::repo::campaign::{CampaignPolicyRow, CampaignRow, VariableCoverageRow};
use tp_db::repo::sequence::{
    SequenceStepRow, SequenceVariableRow, SequenceVariantRow, SequenceVersionRow,
};
use tp_domain::ids::{
    CampaignId, MailboxId, SequenceStepId, SequenceVariantId, SequenceVersionId, TrackId,
    WorkspaceId,
};

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
        .expect("valid")
        .with_timezone(&Utc)
}

fn schedule() -> Schedule {
    Schedule::new(
        vec![SendWindow::weekdays(
            parse_tz("Europe/Lisbon").expect("known zone"),
            NaiveTime::from_hms_opt(9, 0, 0).expect("valid"),
            NaiveTime::from_hms_opt(17, 0, 0).expect("valid"),
        )],
        BTreeSet::new(),
    )
}

fn campaign() -> CampaignRow {
    CampaignRow {
        id: CampaignId::new(),
        workspace_id: WorkspaceId::new(),
        name: "Q1 outbound".to_owned(),
        status: "draft".to_owned(),
        status_reason: None,
        activity_state: "not_started".to_owned(),
        activity_state_at: now(),
        owner_user_id: None,
        created_by_user_id: None,
        start_mode: "manual".to_owned(),
        starts_at: None,
        end_mode: "none".to_owned(),
        ends_at: None,
        end_after_sends: None,
        selection_mode: "explicit".to_owned(),
        mailbox_tag_filter: Vec::new(),
        draft_sequence_version_id: None,
        live_sequence_version_id: None,
        active_clearance_run_id: None,
        audience_revision: 1,
        paused_at: None,
        pause_mode: None,
        pause_reason: None,
        resume_policy: "shift".to_owned(),
        resume_catchup_days: 3,
        stop_requested_at: None,
        stop_finish_in_flight: true,
        activated_at: None,
        first_launched_at: None,
        completed_at: None,
        archived_at: None,
        row_version: 1,
        created_at: now(),
        updated_at: now(),
    }
}

/// A policy with the shipped defaults: provider matching on, tracking off,
/// unsubscribe inserted.
fn policy() -> CampaignPolicyRow {
    CampaignPolicyRow {
        campaign_id: CampaignId::new(),
        workspace_id: WorkspaceId::new(),
        revision: 1,
        policy_hash: None,
        daily_limit: None,
        max_new_leads_per_day: None,
        per_domain_daily_limit: None,
        limit_per_company_per_day: Some(1),
        prioritize_new_leads: false,
        slow_ramp_enabled: true,
        slow_ramp_start: 2,
        slow_ramp_step: 2,
        time_gap_minutes: 9,
        random_extra_minutes_max: 5,
        mailbox_min_gap_seconds: 60,
        mailbox_max_gap_seconds: 360,
        stop_on_reply: true,
        stop_on_auto_reply: false,
        stop_on_click: false,
        stop_on_open: false,
        stop_company_on_reply: false,
        stop_on_goal_reached: true,
        ooo_defer_days: 1,
        open_tracking: false,
        link_tracking: false,
        tracking_domain_id: None,
        delivery_optimization: "text_only_first".to_owned(),
        same_thread_followups: true,
        provider_matching: true,
        provider_matching_wait_minutes: 240,
        allow_risky_emails: false,
        bounce_shield: true,
        sticky_mailbox: true,
        insert_unsubscribe_header: true,
        insert_unsubscribe_link: true,
        sender_identification_block: true,
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to_override: None,
        per_lead_timezone: false,
        timezone_mode: "campaign".to_owned(),
        fallback_tz: "Europe/Lisbon".to_owned(),
        auto_optimize_variants: false,
        auto_optimize_metric: "reply_rate".to_owned(),
        auto_optimize_min_sends_per_variant: 200,
        auto_optimize_min_events: 25,
        auto_optimize_min_p_best: 0.95,
        auto_optimize_min_days: 7,
        auto_optimize_holdout_rate: 0.10,
        variant_assignment_mode: "consistent_letter".to_owned(),
        variant_daily_balancing: true,
        variant_assignment_salt: "0123456789abcdef".to_owned(),
        protection_enabled: true,
        hyper_mode: false,
        updated_by_user_id: None,
        created_at: now(),
        updated_at: now(),
    }
}

fn version() -> SequenceVersionRow {
    SequenceVersionRow {
        id: SequenceVersionId::new(),
        campaign_id: CampaignId::new(),
        version_no: 1,
        status: "published".to_owned(),
        content_hash: Some(vec![7; 32]),
        parent_version_id: None,
        notes: None,
        created_at: now(),
        published_at: Some(now()),
        superseded_at: None,
    }
}

fn email_step(id: SequenceStepId, position: i16) -> SequenceStepRow {
    SequenceStepRow {
        id,
        sequence_version_id: SequenceVersionId::new(),
        track_id: TrackId::new(),
        position,
        kind: "email".to_owned(),
        enabled: true,
        delay_days: 0,
        delay_hours: 0,
        delay_minutes: 0,
        delay_day_basis: "sending_days".to_owned(),
        thread_under_step_id: None,
        task_title: None,
        task_instructions: None,
        task_channel: None,
        task_due_in_days: None,
        task_assignee_strategy: None,
        task_timeout_days: 3,
        branch_combinator: None,
        branch_true_track_id: None,
        branch_on_unmatched: "continue".to_owned(),
        goal_lead_label_id: None,
        goal_exits_lead: true,
        exit_reason: None,
        webhook_url: None,
    }
}

fn variant(step: SequenceStepId, subject: &str, body: &str) -> SequenceVariantRow {
    SequenceVariantRow {
        id: SequenceVariantId::new(),
        sequence_step_id: step,
        label: "A".to_owned(),
        subject: Some(subject.to_owned()),
        body_html: None,
        body_text: Some(body.to_owned()),
        preheader: None,
        enabled: true,
        weight: 100,
        content_hash: None,
        entered_at: now(),
        paused_at: None,
        paused_by_promotion: false,
    }
}

fn healthy_mailbox() -> MailboxReadiness {
    healthy_mailbox_on("google")
}

fn healthy_mailbox_on(esp: &str) -> MailboxReadiness {
    MailboxReadiness {
        id: MailboxId::new(),
        email: format!("dana@{esp}.example.com"),
        domain: Some(format!("{esp}.example.com")),
        esp: Some(esp.to_owned()),
        connected: true,
        spf_passing: Some(true),
        dkim_verified: Some(true),
        dmarc: DmarcReadiness::Verified,
        reply_ingestion_working: Some(true),
        warmup_days: 21,
        daily_limit: 50,
    }
}

fn coverage(key: &str, total: i64, covered: i64) -> VariableCoverageRow {
    let missing = total.saturating_sub(covered);
    #[allow(clippy::cast_precision_loss)]
    let rate = if total == 0 {
        1.0
    } else {
        covered as f64 / total as f64
    };
    VariableCoverageRow {
        variable_key: key.to_owned(),
        audience_revision: 1,
        leads_total: total,
        leads_covered: covered,
        leads_missing: missing,
        coverage_rate: rate,
        computed_at: now(),
    }
}

fn variable(key: &str, resolution: &str) -> SequenceVariableRow {
    SequenceVariableRow {
        sequence_variant_id: SequenceVariantId::new(),
        variable_key: key.to_owned(),
        source: "builtin".to_owned(),
        custom_field_id: None,
        fallback_chain: Vec::new(),
        resolution: resolution.to_owned(),
        transform: None,
        slots: vec!["body_text".to_owned()],
        occurrences: 1,
    }
}

/// One lead as the render check sees it, with the variables it does have.
fn sample_lead(label: &str, variables: &[(&str, &str)]) -> SampleLead {
    SampleLead {
        label: label.to_owned(),
        variables: variables
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

/// An audience that was read in full and renders everything.
fn clean_audience() -> AudienceSample {
    AudienceSample {
        leads: vec![
            sample_lead("dana@northwind.example", &[("first_name", "Dana")]),
            sample_lead("sam@contoso.example", &[("first_name", "Sam")]),
        ],
        truncated: false,
        gathered: true,
    }
}

/// A campaign that should clear.
fn ready() -> ClearanceInputs {
    let step = SequenceStepId::new();
    ClearanceInputs {
        campaign: campaign(),
        policy: policy(),
        one_click_https: true,
        version: version(),
        steps: vec![email_step(step, 1)],
        variants: vec![variant(
            step,
            "Quick question about onboarding",
            "Hi there, saw you are hiring. Worth a chat?",
        )],
        variables: Vec::new(),
        coverage: vec![coverage("first_name", 1_000, 1_000)],
        audience_sample: clean_audience(),
        mailboxes: vec![
            healthy_mailbox_on("google"),
            healthy_mailbox_on("microsoft"),
        ],
        schedule: schedule(),
        audience_size: 1_000,
        suppression_overlap: 0,
        cross_campaign_overlap: 0,
        has_suppression_list: true,
    }
}

fn codes_failing(outcome: &tp_app::services::campaign::ClearanceOutcome) -> BTreeSet<&str> {
    outcome
        .checks
        .iter()
        .filter(|check| check.outcome != "pass")
        .map(|check| check.code)
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_scheduled_campaign_must_have_a_window_before_it_ends() {
    let mut inputs = ready();
    let start = now() + chrono::Duration::days(5);
    inputs.campaign.starts_at = Some(start);
    inputs.campaign.ends_at = Some(start + chrono::Duration::hours(8));
    let blocked = evaluate_clearance(&inputs, now());
    assert!(codes_failing(&blocked).contains("schedule_can_place_allocation"));

    inputs.campaign.ends_at = None;
    let cleared = evaluate_clearance(&inputs, now());
    assert!(!codes_failing(&cleared).contains("schedule_can_place_allocation"));
    assert!(
        cleared
            .forecast
            .completion_date
            .is_some_and(|date| date > start.date_naive())
    );
}

#[test]
fn a_ready_campaign_clears() {
    let outcome = evaluate_clearance(&ready(), now());
    assert_eq!(
        outcome.status,
        "cleared",
        "unexpected findings: {:?}",
        codes_failing(&outcome)
    );
    assert_eq!(outcome.tally.blocking, 0);
    assert!(outcome.blockers().is_empty());
}

#[test]
fn a_ready_campaign_gets_a_completion_date() {
    let outcome = evaluate_clearance(&ready(), now());
    // 1,000 leads across two mailboxes at 50/day = 100/day = 10 sending days.
    assert_eq!(outcome.forecast.daily_capacity, 100);
    assert_eq!(outcome.forecast.sending_days_required, 10);
    assert!(
        outcome.forecast.completion_date.is_some(),
        "launch must tell the operator when this list finishes"
    );
}

#[test]
fn a_campaign_with_no_connected_mailbox_cannot_launch() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.connected = false;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "blocked");
    assert!(
        outcome
            .blockers()
            .contains(&"eligible_mailbox_present".to_owned())
    );
}

#[test]
fn unverified_dkim_blocks_and_names_the_mailbox() {
    let mut inputs = ready();
    if let Some(mailbox) = inputs.mailboxes.first_mut() {
        mailbox.dkim_verified = Some(false);
        mailbox.email = "broken@example.com".to_owned();
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(outcome.blockers().contains(&"dkim_verified".to_owned()));
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "dkim_verified" && check.outcome == "fail")
        .expect("the failing check is present");
    assert_eq!(
        finding.subject_label.as_deref(),
        Some("broken@example.com"),
        "the operator needs to know which mailbox, not that one of them is broken"
    );
    assert!(
        finding.fix_target.is_some(),
        "the Fix button needs a target"
    );
}

#[test]
fn broken_reply_ingestion_blocks_because_stop_on_reply_cannot_fire() {
    // This is the finding that matters most: a campaign that cannot read
    // replies will keep emailing people who already answered.
    let mut inputs = ready();
    if let Some(mailbox) = inputs.mailboxes.first_mut() {
        mailbox.reply_ingestion_working = Some(false);
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"reply_ingestion_working".to_owned())
    );
}

#[test]
fn a_monitoring_policy_is_published_and_does_not_block_launch() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.dmarc = DmarcReadiness::Monitoring;
    }
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "dmarc_present")
        .expect("DMARC check");
    assert_eq!(outcome.status, "cleared");
    assert_eq!(finding.severity, "warning");
    assert!(finding.message.contains("published with p=none"));
    assert!(!finding.message.contains("No DMARC"));
}

#[test]
fn a_missing_dmarc_record_warns_but_does_not_block() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.dmarc = DmarcReadiness::Invalid;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "cleared", "a warning must not block launch");
    assert!(outcome.tally.warning > 0);
}

#[test]
fn an_unwarmed_mailbox_warns() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.warmup_days = 0;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(codes_failing(&outcome).contains("mailbox_warmth"));
    assert_eq!(outcome.status, "cleared");
}

#[test]
fn provider_matching_with_one_provider_warns_that_it_cannot_match() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.esp = Some("google".to_owned());
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(codes_failing(&outcome).contains("provider_mix"));
}

#[test]
fn a_variable_with_gaps_and_no_fallback_blocks_the_launch() {
    // The headline check. 5,160 leads with no company name and a tag with no
    // resolution means 5,160 emails with a hole in them.
    let mut inputs = ready();
    inputs.coverage = vec![coverage("company", 40_019, 34_859)];
    inputs.variables = vec![variable("company", "none")];
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "blocked");
    assert!(outcome.blockers().contains(&"variable_coverage".to_owned()));
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "variable_coverage" && check.outcome == "fail")
        .expect("the finding is present");
    assert!(
        finding.message.contains("5160"),
        "the operator needs the number: {}",
        finding.message
    );
}

#[test]
fn a_variable_with_gaps_and_a_fallback_does_not_block() {
    let mut inputs = ready();
    inputs.coverage = vec![coverage("company", 40_019, 34_859)];
    inputs.variables = vec![variable("company", "fallback_text")];
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "cleared");
    assert!(codes_failing(&outcome).contains("variable_coverage"));
}

#[test]
fn a_variable_set_to_hold_lead_warns_that_leads_will_be_held_out() {
    let mut inputs = ready();
    inputs.coverage = vec![coverage("company", 1_000, 900)];
    inputs.variables = vec![variable("company", "hold_lead")];
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "variable_coverage" && check.outcome != "pass")
        .expect("the finding is present");
    assert!(
        finding.message.contains("held"),
        "the operator must know these leads are dropped, not personalised: {}",
        finding.message
    );
    assert_eq!(
        outcome.status, "cleared",
        "a hold is a warning, not a blocker"
    );
}

#[test]
fn uncomputed_coverage_degrades_rather_than_passing() {
    // A check that could not run is not a check that passed. A degraded
    // blocking check keeps launch disabled.
    let mut inputs = ready();
    inputs.coverage = Vec::new();
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "degraded");
    assert!(outcome.tally.degraded > 0);
    assert!(outcome.blockers().contains(&"variable_coverage".to_owned()));
}

// ── render_check: the per-lead question `variable_coverage` cannot answer ────

#[test]
fn a_lead_with_no_value_for_an_unfallbacked_tag_blocks_the_launch() {
    // The whole point of the check. Two leads, one of them missing the variable
    // the subject line needs, and the tag has no fallback. `variable_coverage`
    // is untouched and still passes here — this finding is the only one that
    // knows a specific lead cannot be rendered.
    let mut inputs = ready();
    let step = inputs.steps[0].id;
    inputs.variants = vec![variant(
        step,
        "{{first_name}}, quick question",
        "Saw you are hiring. Worth a chat?",
    )];
    inputs.audience_sample = AudienceSample {
        leads: vec![
            sample_lead("dana@northwind.example", &[("first_name", "Dana")]),
            sample_lead("sam@contoso.example", &[("company_name", "Contoso")]),
        ],
        truncated: false,
        gathered: true,
    };
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(
        outcome.status, "blocked",
        "a lead that cannot be rendered must stop the launch, not the send"
    );
    assert!(outcome.blockers().contains(&"render_check".to_owned()));
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "render_check" && check.outcome == "fail")
        .expect("the finding is present");
    assert!(
        finding.message.contains("1 of 2 leads checked"),
        "the operator needs the count: {}",
        finding.message
    );
    assert!(
        finding.message.contains("sam@contoso.example"),
        "and which lead, so they can look at the row: {}",
        finding.message
    );
    assert!(
        finding.message.contains("first_name"),
        "and which variable: {}",
        finding.message
    );
    assert_eq!(finding.observed, Some(1), "one of the two rendered");
    assert_eq!(finding.expected, Some(2));
    assert_eq!(finding.subject_kind, Some("sequence_variant"));
}

#[test]
fn a_chained_fallback_renders_for_a_lead_the_coverage_figures_call_missing() {
    // The two checks disagreeing, on purpose, and the render check being the
    // one that is right about what the recipient will see.
    //
    // `capture_variables` stores a chained tag under the *head* variable, so
    // `count_coverage` counts `first_name` and reports Sam as missing it. Sam is
    // missing it. Sam also has a company name, `{{first_name|company_name}}`
    // walks the chain, and Sam's message renders. Coverage warns; the render
    // check must not, because there is no hole to warn about.
    let mut inputs = ready();
    let step = inputs.steps[0].id;
    inputs.variants = vec![variant(
        step,
        "A note for {{first_name|company_name}}",
        "Worth a chat?",
    )];
    inputs.coverage = vec![coverage("first_name", 2, 1)];
    inputs.variables = vec![variable("first_name", "fallback_text")];
    inputs.audience_sample = AudienceSample {
        leads: vec![
            sample_lead("dana@northwind.example", &[("first_name", "Dana")]),
            sample_lead("sam@contoso.example", &[("company_name", "Contoso")]),
        ],
        truncated: false,
        gathered: true,
    };
    let outcome = evaluate_clearance(&inputs, now());

    let coverage_finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "variable_coverage")
        .expect("the coverage finding is present");
    assert_ne!(
        coverage_finding.outcome, "pass",
        "the premise of this test is that the per-variable figures do flag Sam"
    );

    let render = outcome
        .checks
        .iter()
        .find(|check| check.code == "render_check")
        .expect("the render finding is present");
    assert_eq!(
        render.outcome, "pass",
        "the chain resolves for both leads, so nothing is held: {}",
        render.message
    );
    assert_eq!(
        render.observed,
        Some(2),
        "both leads rendered, including the one coverage counts as missing"
    );
    assert_eq!(
        outcome.status,
        "cleared",
        "unexpected findings: {:?}",
        codes_failing(&outcome)
    );
}

#[test]
fn one_lead_broken_in_two_slots_is_counted_once() {
    // A lead missing `first_name` in both the subject and the body is one
    // broken message, not two. Counting slots instead of leads is how "412
    // leads" becomes a number nobody can reconcile with their audience size.
    let mut inputs = ready();
    let step = inputs.steps[0].id;
    inputs.variants = vec![variant(
        step,
        "{{first_name}}, quick question",
        "Hi {{first_name}}, saw you are hiring.",
    )];
    inputs.audience_sample = AudienceSample {
        leads: vec![sample_lead("sam@contoso.example", &[("city", "Lisbon")])],
        truncated: false,
        gathered: true,
    };
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "render_check" && check.outcome == "fail")
        .expect("the finding is present");
    assert!(
        finding.message.contains("1 of 1 leads checked"),
        "one lead, one failure: {}",
        finding.message
    );
    assert_eq!(finding.observed, Some(0));
    assert_eq!(finding.expected, Some(1));
    assert_eq!(
        outcome
            .checks
            .iter()
            .filter(|check| check.code == "render_check")
            .count(),
        1,
        "one finding per variant, not one per slot — `clearance_check_unique_idx` \
         is on (run, code, subject_id) and a second row for the same variant \
         would not insert"
    );
}

#[test]
fn an_unread_audience_degrades_rather_than_passing() {
    // The zero-is-not-a-result rule, as a finding. An empty sample renders
    // clean; a sample that was never read must not be reported as one.
    let mut inputs = ready();
    inputs.audience_sample = AudienceSample::default();
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "degraded");
    assert!(outcome.blockers().contains(&"render_check".to_owned()));
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "render_check")
        .expect("the finding is present");
    assert_eq!(finding.outcome, "degraded");
    assert_ne!(finding.outcome, "pass");
}

#[test]
fn a_truncated_sample_says_so_rather_than_claiming_the_whole_audience() {
    // A clean sample is not proof of a clean audience, and the message must not
    // let an operator read it as one.
    let mut inputs = ready();
    inputs.audience_sample.truncated = true;
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "render_check")
        .expect("the finding is present");
    assert_eq!(finding.outcome, "pass");
    assert!(
        finding.message.contains("the first 2 leads"),
        "a partial check must name its slice: {}",
        finding.message
    );
    assert!(
        finding.message.contains("larger than this check renders"),
        "and say the rest were not rendered: {}",
        finding.message
    );
}

#[test]
fn a_disabled_variant_is_not_rendered_against_the_audience() {
    // A paused variant is never drawn, so blocking a launch on copy that cannot
    // be sent would be a finding the operator cannot act on except by deleting
    // work they meant to keep.
    let mut inputs = ready();
    let step = inputs.steps[0].id;
    let mut broken = variant(step, "{{nowhere}} hello", "body");
    broken.enabled = false;
    inputs.variants.push(broken);
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(
        outcome.status,
        "cleared",
        "unexpected findings: {:?}",
        codes_failing(&outcome)
    );
}

#[test]
fn removing_every_unsubscribe_mechanism_blocks_the_launch() {
    let mut inputs = ready();
    inputs.policy.insert_unsubscribe_header = false;
    inputs.policy.insert_unsubscribe_link = false;
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"unsubscribe_mechanism".to_owned())
    );
}

#[test]
fn one_click_headers_require_https_but_body_links_alone_do_not() {
    let mut inputs = ready();
    inputs.one_click_https = false;
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "blocked");
    assert!(outcome.checks.iter().any(|check| {
        check.code == "unsubscribe_header_required"
            && check.severity == "blocking"
            && check.message.contains("TP_PUBLIC_URL")
    }));
    inputs.policy.insert_unsubscribe_header = false;
    inputs.policy.insert_unsubscribe_link = true;
    assert_eq!(evaluate_clearance(&inputs, now()).status, "cleared");
    inputs.policy.insert_unsubscribe_header = true;
    inputs.one_click_https = true;
    assert_eq!(evaluate_clearance(&inputs, now()).status, "cleared");
    inputs.one_click_https = false;
    inputs.steps.clear();
    assert!(
        !codes_failing(&evaluate_clearance(&inputs, now())).contains("unsubscribe_header_required")
    );
}

#[test]
fn turning_off_only_the_header_warns() {
    let mut inputs = ready();
    inputs.policy.insert_unsubscribe_header = false;
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "cleared");
    assert!(codes_failing(&outcome).contains("unsubscribe_header_required"));
}

#[test]
fn tracking_without_a_tracking_domain_blocks() {
    let mut inputs = ready();
    inputs.policy.open_tracking = true;
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"tracking_domain_ready".to_owned())
    );
}

#[test]
fn a_sequence_with_no_enabled_email_step_blocks() {
    let mut inputs = ready();
    for step in &mut inputs.steps {
        step.enabled = false;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"step_bodies_present".to_owned())
    );
}

#[test]
fn a_first_step_variant_with_no_subject_blocks() {
    let step = SequenceStepId::new();
    let mut inputs = ready();
    inputs.steps = vec![email_step(step, 1)];
    inputs.variants = vec![variant(step, "   ", "Body")];
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"step_one_subject_present".to_owned())
    );
}

#[test]
fn an_empty_audience_blocks_rather_than_launching_into_nothing() {
    let mut inputs = ready();
    inputs.audience_size = 0;
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"audience_non_empty".to_owned())
    );
}

#[test]
fn a_large_suppression_overlap_warns_and_names_the_number() {
    let mut inputs = ready();
    inputs.suppression_overlap = 300; // 30% of 1,000
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "suppression_overlap")
        .expect("present");
    assert_eq!(finding.severity, "warning");
    assert_eq!(finding.observed, Some(300));
    assert_eq!(finding.expected, Some(1_000));
}

#[test]
fn a_small_suppression_overlap_passes_but_still_reports_the_count() {
    let mut inputs = ready();
    inputs.suppression_overlap = 3;
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "suppression_overlap")
        .expect("present");
    assert_eq!(finding.outcome, "pass");
    assert_eq!(finding.observed, Some(3));
}

#[test]
fn a_workspace_with_no_suppression_list_warns() {
    let mut inputs = ready();
    inputs.has_suppression_list = false;
    let outcome = evaluate_clearance(&inputs, now());
    assert!(codes_failing(&outcome).contains("suppression_import_present"));
}

#[test]
fn leads_live_in_another_campaign_warn() {
    let mut inputs = ready();
    inputs.cross_campaign_overlap = 42;
    let outcome = evaluate_clearance(&inputs, now());
    assert!(codes_failing(&outcome).contains("cross_campaign_overlap"));
    assert_eq!(outcome.status, "cleared");
}

#[test]
fn a_campaign_with_no_sending_window_blocks() {
    let mut inputs = ready();
    inputs.schedule = Schedule::default();
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"schedule_can_place_allocation".to_owned())
    );
}

#[test]
fn a_list_that_would_take_years_warns_with_its_date() {
    let mut inputs = ready();
    inputs.audience_size = 400_000;
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "capacity_vs_list_size")
        .expect("present");
    assert_eq!(finding.severity, "warning");
    assert!(
        finding.message.contains("sending day"),
        "the warning must state the runway: {}",
        finding.message
    );
}

#[test]
fn zero_capacity_blocks_because_the_list_would_never_finish() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.daily_limit = 0;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(
        outcome
            .blockers()
            .contains(&"capacity_vs_list_size".to_owned())
    );
}

#[test]
fn a_shouty_subject_is_a_warning_and_never_a_score() {
    let step = SequenceStepId::new();
    let mut inputs = ready();
    inputs.steps = vec![email_step(step, 1)];
    inputs.variants = vec![variant(step, "URGENT ACT NOW", "Body")];
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "spam_signal_scan")
        .expect("present");
    assert_eq!(finding.severity, "warning");
    assert!(
        !finding.message.contains('%'),
        "a spam scan that reports a percentage reports a number nobody measured"
    );
}

#[test]
fn a_link_shortener_is_named_in_the_scan() {
    let step = SequenceStepId::new();
    let mut inputs = ready();
    inputs.steps = vec![email_step(step, 1)];
    inputs.variants = vec![variant(step, "Hello", "Have a look https://bit.ly/x")];
    let outcome = evaluate_clearance(&inputs, now());
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "spam_signal_scan")
        .expect("present");
    assert!(finding.message.contains("bit.ly"));
}

#[test]
fn blockers_are_listed_first_so_the_ui_can_expand_the_first_one() {
    let mut inputs = ready();
    inputs.audience_size = 0;
    for mailbox in &mut inputs.mailboxes {
        mailbox.dmarc = DmarcReadiness::Invalid;
    }
    let outcome = evaluate_clearance(&inputs, now());
    let first = outcome.checks.first().expect("at least one finding");
    assert!(
        first.blocks(),
        "the first finding must be the one stopping the launch"
    );
}

#[test]
fn the_tally_adds_up_to_the_number_of_checks() {
    let outcome = evaluate_clearance(&ready(), now());
    let total = usize::try_from(outcome.tally.total).expect("a sane count");
    assert_eq!(total, outcome.checks.len());
    assert!(outcome.tally.passed <= outcome.tally.total);
}

#[test]
fn capacity_is_bounded_by_whichever_ceiling_binds_first() {
    let boxes = vec![healthy_mailbox(), healthy_mailbox(), healthy_mailbox()];
    assert_eq!(daily_capacity(&boxes, None), 150);
    assert_eq!(
        daily_capacity(&boxes, Some(40)),
        40,
        "the campaign ceiling must bind, not be added to the mailbox total"
    );
}

#[test]
fn a_disconnected_mailbox_contributes_nothing_to_capacity() {
    let mut disconnected = healthy_mailbox();
    disconnected.connected = false;
    assert_eq!(daily_capacity(&[healthy_mailbox(), disconnected], None), 50);
}

#[test]
fn an_unmeasured_authentication_signal_degrades_rather_than_failing() {
    // A domain nobody has checked yet is not a broken domain. Reporting it as
    // a failure would block every first launch with a finding the operator
    // cannot act on; reporting it as a pass would wave an unauthenticated
    // domain through. It is degraded: launch stays disabled, and the message
    // says the check has not run.
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.dkim_verified = None;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert_eq!(outcome.status, "degraded");
    let finding = outcome
        .checks
        .iter()
        .find(|check| check.code == "dkim_verified")
        .expect("present");
    assert_eq!(finding.outcome, "degraded");
    assert_ne!(
        finding.outcome, "fail",
        "an absent check is not a failed check"
    );
    assert!(
        finding.message.contains("not been checked"),
        "the message must say what happened: {}",
        finding.message
    );
}

#[test]
fn an_unmeasured_dmarc_record_still_only_degrades() {
    let mut inputs = ready();
    for mailbox in &mut inputs.mailboxes {
        mailbox.dmarc = DmarcReadiness::Unchecked;
    }
    let outcome = evaluate_clearance(&inputs, now());
    assert!(outcome.tally.degraded > 0);
}
