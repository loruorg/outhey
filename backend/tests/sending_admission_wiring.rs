//! Admission is on the live send path, before anything is spent.
//!
//! # The gap this covers
//!
//! `tp_app::services::sending::admit` was complete, documented and tested, and
//! **nothing in production called it**. Twenty-odd branches of a decision
//! ladder ran only from `tests/sending_admission.rs`. Four of its rungs are
//! enforced nowhere else, so four protections were silently off:
//!
//! | rung | what was happening without it |
//! |---|---|
//! | `removed_from_list` | `LeadService::recycle` sets `lead.deleted_at` and touches no `scheduled_send` row, so the outbox kept emailing people in the recycle bin |
//! | `risky_unverified` | `campaign_policy.allow_risky_emails = false` decided nothing at send time |
//! | `company_cap_reached` | `campaign_policy.limit_per_company_per_day` was a column nothing read |
//! | `no_timezone` | `campaign_policy.per_lead_timezone` could not hold a lead whose zone was unknown |
//!
//! Suppression is **not** in that list. It is enforced separately, in
//! `jobs/campaign_tick.rs`'s batch guard, and this file does not claim to be
//! what makes it work.
//!
//! # The two properties, and why each is a separate test
//!
//! 1. **The decision is right.** Facts → [`admit`] → an action. Pure, so every
//!    arm runs here with no database.
//! 2. **The decision is reached.** A correct gate nobody calls is the defect
//!    being fixed, so the wiring itself is asserted: `admit_send` is called by
//!    `SendEmailHandler::execute`, and it is called **before**
//!    `SendingService::claim` — which is where the mailbox's daily ceiling is
//!    spent and the plan's period allowance is enforced. A refusal after the
//!    claim would have consumed a slot on a message that never leaves.
//!
//! The second is a source-shape test, in the same style as
//! `sent_event_atomicity.rs`. It cannot prove the handler runs; it can and does
//! fail the moment the call is deleted, moved after the claim, or made
//! non-blocking.
//!
//! # What is still not proven
//!
//! Nothing below the source reads has ever been executed against a database.
//! Specifically, **nothing anywhere in this repository's test suite** shows:
//! that `admission_facts` and `company_sends_today` parse and return what their
//! column lists claim; that `send_repo::skip` and `send_repo::defer` are
//! accepted by `scheduled_send_guard()` from `planned` and from `deferred`;
//! that `0193` applies; or that a refused send leaves
//! `mailbox_daily.campaign_sent` untouched. The last is the assertion this file
//! most wants, and it needs a fixture — workspace, mailbox, published sequence,
//! enrolled lead, planned send — that the suite does not yet build.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one. `a_refused_send_leaves_the_mailbox_ceiling_untouched` was
//! `#[ignore]`d and called `require_database_url`, which made it look migrated,
//! so CI's `database` job selected it — and its body only printed. It reported
//! `ok` in the one run that is supposed to be the real assurance, for an
//! assertion that was never written.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed so a database-gated skip announces itself, because
// a skip nobody can see is indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::{DateTime, Utc};
use tp_app::services::sending::{
    AdmissionPolicy, SendAdmission, admit, company_cap_key, lead_facts, route_admission,
};
use tp_db::repo::campaign::AdmissionFactsRow;
use tp_db::repo::scheduled_send::{DeferReason, SkipReason};
use tp_domain::ids::LeadId;

const SEND_EMAIL: &str = include_str!("../crates/tp-app/src/jobs/send_email.rs");
const SENDING: &str = include_str!("../crates/tp-app/src/services/sending.rs");

fn at(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("a valid instant")
        .with_timezone(&Utc)
}

fn now() -> DateTime<Utc> {
    at("2026-01-05T09:00:00Z")
}

fn tomorrow() -> DateTime<Utc> {
    at("2026-01-06T00:00:00Z")
}

/// A campaign that refuses risky addresses, stops on a reply, and caps one
/// company at two sends a day. The three switches whose rungs this file is
/// about, plus the default for the fourth.
fn policy() -> AdmissionPolicy {
    AdmissionPolicy {
        allow_risky_emails: false,
        stop_on_reply: true,
        stop_company_on_reply: false,
        stop_on_goal_reached: true,
        limit_per_company_per_day: Some(2),
        per_lead_timezone: false,
        exclude_active_in_other_campaigns: false,
    }
}

/// The row `repo::campaign::admission_facts` returns for a lead with nothing
/// wrong with it.
fn clean_row() -> AdmissionFactsRow {
    AdmissionFactsRow {
        lead_id: LeadId::new(),
        email: "dana@acme.example".to_owned(),
        company_domain: Some("acme.example".to_owned()),
        deleted: false,
        removed_from_list: false,
        unsubscribed: false,
        suppressed: false,
        replied: false,
        bounced: false,
        risky_unverified: false,
        timezone: None,
        sequence_step_id: None,
        sequence_version_id: None,
    }
}

/// The whole send-time chain, minus the two reads: what the database said,
/// through the ladder, to what the send path does about it.
fn decide(row: &AdmissionFactsRow, policy: AdmissionPolicy, company_today: i32) -> SendAdmission {
    route_admission(
        admit(&lead_facts(row), &[], policy, company_today, now()),
        tomorrow(),
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. The decision
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_lead_removed_from_the_list_never_reaches_the_claim() {
    // The arm the brief names first. `removed_from_list` is reached two ways
    // and both must stop the send: the enrolment was taken out of the
    // audience, or the lead itself went to the recycle bin.
    let mut removed = clean_row();
    removed.removed_from_list = true;
    let action = decide(&removed, policy(), 0);
    assert!(
        !action.proceeds(),
        "a lead the operator removed must not be claimed"
    );
    assert_eq!(action.reason(), "removed_from_list");
    assert!(matches!(
        action,
        SendAdmission::Refused {
            skip_reason: SkipReason::LeadDeleted,
            ..
        }
    ));

    let mut recycled = clean_row();
    recycled.deleted = true;
    let action = decide(&recycled, policy(), 0);
    assert!(
        !action.proceeds(),
        "recycling a lead withdraws no sends, so this rung is the only thing that stops one"
    );
    assert_eq!(action.reason(), "removed_from_list");
}

#[test]
fn the_same_lead_still_sends_when_it_is_in_the_audience() {
    // The control. Without it, a gate that refused everything would pass the
    // test above and stop the product.
    assert_eq!(decide(&clean_row(), policy(), 0), SendAdmission::Proceed);
}

#[test]
fn a_company_at_its_daily_cap_is_held_and_the_one_below_it_goes_out() {
    // The second arm the brief names. Both directions, because a cap that
    // holds at `n - 1` is as broken as one that never holds.
    let below = decide(&clean_row(), policy(), 1);
    assert_eq!(
        below,
        SendAdmission::Proceed,
        "one under the cap still goes"
    );

    let at_cap = decide(&clean_row(), policy(), 2);
    assert!(!at_cap.proceeds(), "the second send of the day is the last");
    assert_eq!(at_cap.reason(), "company_cap_reached");
    assert!(
        matches!(at_cap, SendAdmission::Held { retry_at, .. } if retry_at == tomorrow()),
        "held until the campaign's next local day, when the cap resets"
    );
}

#[test]
fn a_capped_company_is_held_rather_than_skipped_because_skipping_loses_the_step() {
    // `skipped` is terminal, and the tick advanced this lead's step pointer
    // when it planned the row. A skip here would mean the lead never receives
    // that step at all — the cap would silently delete a message rather than
    // delay it.
    let held = decide(&clean_row(), policy(), 5);
    assert!(
        matches!(held, SendAdmission::Held { .. }),
        "a cap is a wait, not a decision about the person: {held:?}"
    );
    assert!(!matches!(held, SendAdmission::Refused { .. }));
}

#[test]
fn no_cap_configured_means_no_cap_applied() {
    // `limit_per_company_per_day` is null by default. A gate that treated
    // `None` as zero would stop every campaign in every workspace.
    let uncapped = AdmissionPolicy {
        limit_per_company_per_day: None,
        ..policy()
    };
    assert_eq!(
        decide(&clean_row(), uncapped, 10_000),
        SendAdmission::Proceed
    );
}

#[test]
fn the_cap_actually_asks_for_a_count_and_asks_for_it_about_the_right_company() {
    // The link `admit` itself cannot check. Its company rung compares a number
    // against the ceiling and never reads the domain, so a caller that passed
    // zero unconditionally would satisfy every ladder test above and leave the
    // cap dead. `company_cap_key` is that caller's decision, made visible.
    let row = clean_row();
    assert_eq!(
        company_cap_key(policy(), &lead_facts(&row)),
        Some("acme.example"),
        "a capped campaign must count today's sends to this lead's company"
    );

    let uncapped = AdmissionPolicy {
        limit_per_company_per_day: None,
        ..policy()
    };
    assert_eq!(
        company_cap_key(uncapped, &lead_facts(&row)),
        None,
        "no cap means no join against `lead` on the hot path"
    );

    for blank in [None, Some(String::new()), Some("   ".to_owned())] {
        let mut anonymous = clean_row();
        anonymous.company_domain = blank.clone();
        assert_eq!(
            company_cap_key(policy(), &lead_facts(&anonymous)),
            None,
            "there is no company to count against for {blank:?}"
        );
    }
}

#[test]
fn verification_saying_risky_holds_the_lead_and_the_switch_releases_it() {
    let mut risky = clean_row();
    risky.risky_unverified = true;
    let held = decide(&risky, policy(), 0);
    assert_eq!(held.reason(), "risky_unverified");
    assert!(!held.proceeds());

    let opted_in = AdmissionPolicy {
        allow_risky_emails: true,
        ..policy()
    };
    assert_eq!(
        decide(&risky, opted_in, 0),
        SendAdmission::Proceed,
        "`allow_risky_emails` must actually let the same lead through"
    );
}

#[test]
fn a_lead_with_no_zone_is_held_only_by_a_campaign_that_sends_in_lead_time() {
    let row = clean_row();
    assert!(row.timezone.is_none());
    assert_eq!(
        decide(&row, policy(), 0),
        SendAdmission::Proceed,
        "`per_lead_timezone` is off by default and must not hold anything"
    );

    let per_lead = AdmissionPolicy {
        per_lead_timezone: true,
        ..policy()
    };
    let held = decide(&row, per_lead, 0);
    assert_eq!(held.reason(), "no_timezone");
    assert!(!held.proceeds());

    let mut zoned = clean_row();
    zoned.timezone = Some("Europe/Berlin".to_owned());
    assert_eq!(decide(&zoned, per_lead, 0), SendAdmission::Proceed);
}

#[test]
fn the_reason_the_operator_sees_is_the_one_that_actually_decided_it() {
    // Order matters: a lead who is both removed and at their company's cap is
    // removed, because "they are not in the audience" outranks "wait until
    // tomorrow" and the second answer would promise a send that never comes.
    let mut both = clean_row();
    both.removed_from_list = true;
    both.risky_unverified = true;
    assert_eq!(decide(&both, policy(), 99).reason(), "removed_from_list");
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. The wiring — the half that was missing
// ─────────────────────────────────────────────────────────────────────────────

/// The body of `SendEmailHandler::execute`, from its signature to the doc
/// comment of the next item in the impl.
fn execute_body() -> &'static str {
    let start = SEND_EMAIL
        .find("async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope)")
        .expect("SendEmailHandler::execute still exists");
    let rest = &SEND_EMAIL[start..];
    let end = rest
        .find("\n    /// ")
        .expect("another documented item follows execute");
    &rest[..end]
}

/// The body of `SendingService::admit_send`, same convention.
fn admit_send_body() -> &'static str {
    let start = SENDING
        .find("pub async fn admit_send(")
        .expect("SendingService::admit_send still exists");
    let rest = &SENDING[start..];
    let end = rest
        .find("\n    /// ")
        .expect("another documented item follows admit_send");
    &rest[..end]
}

#[test]
fn the_send_handler_calls_admission() {
    // The one assertion that would have caught the original defect. `admit`
    // had zero production callers; `execute` is the production caller.
    let body = execute_body();
    assert!(
        body.contains(".admit_send("),
        "SendEmailHandler::execute must call SendingService::admit_send; without it the \
         removed-from-list, risky-unverified, per-company-cap and per-lead-timezone rungs are \
         dead code again"
    );
}

#[test]
fn admission_runs_before_the_claim_that_spends_the_ceiling() {
    // `claim` reserves `mailbox_daily.campaign_sent` and enforces the plan's
    // period allowance inside one transaction. A refusal decided after it has
    // already spent both on a message that will never be sent, and handing the
    // slot back is a second write that can fail.
    let body = execute_body();
    let admission = body
        .find(".admit_send(")
        .expect("execute calls admit_send at all");
    let claim = body.find(".claim(").expect("execute still claims");
    assert!(
        admission < claim,
        "admission must be decided before the claim spends the mailbox ceiling \
         (admit_send at {admission}, claim at {claim})"
    );
}

#[test]
fn both_refusal_arms_return_before_the_claim() {
    // Ordering alone is not enough: a call whose answer is ignored is not a
    // gate. Each refusing arm has to leave the function, and each arm is
    // checked inside **its own** span — an earlier version of this test sliced
    // every arm to the claim, so the `Held` arm's `return` satisfied the
    // `Refused` arm's assertion and deleting the latter passed.
    let body = execute_body();
    let claim = body.find(".claim(").expect("execute still claims");
    let refused = body
        .find("SendAdmission::Refused")
        .expect("execute handles an excluded lead");
    let held = body
        .find("SendAdmission::Held")
        .expect("execute handles a held lead");
    let proceed = body
        .find("SendAdmission::Proceed => {}")
        .expect("the admitted arm falls through to the claim");
    assert!(
        refused < held && held < proceed && proceed < claim,
        "the three arms must be decided, in order, before the claim \
         (refused {refused}, held {held}, proceed {proceed}, claim {claim})"
    );

    for (arm, span) in [
        ("SendAdmission::Refused", &body[refused..held]),
        ("SendAdmission::Held", &body[held..proceed]),
    ] {
        assert!(
            span.contains("return Ok(Outcome::"),
            "{arm} must return from its own arm, or execution falls through to the claim \
             and spends a ceiling on a lead admission already refused"
        );
    }
}

#[test]
fn the_gate_itself_spends_nothing() {
    // `admit_send` writes the *answer* — a skip or a defer — and nothing else.
    // A reservation, a claim or a `sent` write inside the gate would put the
    // spend back before the decision.
    let body = admit_send_body();
    for forbidden in [
        "reserve_mailbox_day",
        "commit_claim",
        "mark_sent",
        "begin_sending",
    ] {
        assert!(
            !body.contains(forbidden),
            "admit_send must not call {forbidden}: the whole point of deciding before the \
             claim is that a refused lead costs nothing"
        );
    }
    assert!(
        body.contains("send_repo::skip("),
        "an excluded lead's row must be withdrawn"
    );
    assert!(
        body.contains("send_repo::defer("),
        "a held lead's row must stay recoverable"
    );
    assert!(
        body.contains("admit(&facts"),
        "admit_send must run the ladder rather than reimplementing part of it"
    );
    assert!(
        body.contains("record_admission"),
        "a withdrawn send whose reason was not recorded is a lead that vanished from the \
         audience screen with no explanation"
    );
}

#[test]
fn only_a_campaign_step_is_subject_to_admission() {
    // A human's reply, a forward, an agent draft or a test send is not a
    // campaign step, and holding one because the recipient's company already
    // had two sequence emails today would be absurd. The predicate lives in
    // `scheduled_lead`, whose `None` is what makes `admit_send` short-circuit.
    let start = SEND_EMAIL
        .find("async fn scheduled_lead(")
        .expect("the subject lookup exists");
    let body = &SEND_EMAIL[start..];
    let end = body.find("\n}\n").expect("the function is closed");
    let body = &body[..end];
    assert!(
        body.contains("row.kind == ADMITTED_KIND"),
        "admission must apply to campaign steps only"
    );
    assert!(
        SEND_EMAIL.contains(r#"const ADMITTED_KIND: &str = "campaign_step";"#),
        "the kind must match `scheduled_send_kind`'s vocabulary in 0111"
    );
}

#[test]
fn the_gate_reads_the_facts_fresh_rather_than_trusting_the_plan() {
    // The payload is identifiers only and the tick may have planned this row
    // days ago. Reading `campaign_lead` and `lead` here is the only way the
    // four rungs can see a change that happened since.
    let body = admit_send_body();
    assert!(
        body.contains("campaign_repo::admission_facts("),
        "admit_send must re-read the lead's standing facts at send time"
    );
    assert!(
        body.contains("campaign_repo::company_sends_today("),
        "the per-company cap needs today's count, and nothing else computes it"
    );
}

#[test]
fn every_switch_the_four_rungs_read_is_projected_from_the_campaign_policy() {
    // `AdmissionPolicy::from(&CampaignPolicyRow)` is the seam where a dropped
    // field would silently disable a rung again — the same class of defect as
    // the missing call, one level down.
    let start = SENDING
        .find("impl From<&campaign_repo::CampaignPolicyRow> for AdmissionPolicy {")
        .expect("the projection exists");
    let rest = &SENDING[start..];
    let end = rest.find("\n}\n").expect("the impl is closed");
    let body = &rest[..end];
    for column in [
        "row.allow_risky_emails",
        "row.per_lead_timezone",
        "row.limit_per_company_per_day",
        "row.stop_on_reply",
        "row.stop_company_on_reply",
        "row.stop_on_goal_reached",
    ] {
        assert!(
            body.contains(column),
            "{column} must reach the ladder; a projection that drops it leaves that rung dead"
        );
    }
}

#[test]
fn the_held_defer_reason_is_the_one_the_migration_permits() {
    // `scheduled_send.defer_reason` has a check constraint.
    // `0193_admission_defer_reason.sql` adds exactly this value; a rename on
    // either side is a constraint violation while withdrawing a send.
    assert_eq!(DeferReason::AdmissionHeld.as_str(), "admission_held");
    let migration = include_str!("../migrations/0193_admission_defer_reason.sql");
    assert!(
        migration.contains("'admission_held'"),
        "the migration must permit the value the code writes"
    );
    assert!(
        admit_send_body().contains("DeferReason::AdmissionHeld"),
        "a held lead defers under the admission reason, not under a limit that did not hold it"
    );
}
