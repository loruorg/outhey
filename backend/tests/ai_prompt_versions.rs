//! Prompt versions are immutable, and the run plan is honest about what it did.
//!
//! The property this file exists to protect: **a personalisation line that went
//! to ten thousand prospects stays explainable.** That rests on one rule — a
//! version is written once and never edited — and on a handful of smaller ones
//! that are easy to erode: a skipped row costs nothing, a held row is not
//! output, an unpriced call is not a free call, and a validator nobody
//! implemented is not a validator that passed.
//!
//! Most of this runs with no database in reach, because these are properties of
//! the code. The queries are exercised against a real schema at the bottom,
//! gated on `OUTHEY_TEST_DATABASE_URL` and skipping loudly when it is unset:
//! a suite that goes red for a missing dependency teaches people to ignore red
//! suites.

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

use std::collections::BTreeMap;

use tp_app::services::ai::{
    Validator, brief_context, missing_inputs, parse_validators, price, render, review_state_for,
    template_placeholders,
};
use tp_db::repo::ai_prompt::{COST_SOURCES, FALLBACK_KINDS, GENERATION_STATUSES, REVIEW_STATES};

fn facts() -> BTreeMap<String, String> {
    let mut facts = BTreeMap::new();
    facts.insert("first_name".to_owned(), "Ada".to_owned());
    facts.insert("company_name".to_owned(), "Analytical Engines".to_owned());
    facts.insert("custom_fields.icp_score".to_owned(), "82".to_owned());
    facts
}

// ── the immutability rule, as the schema states it ──────────────────────────

#[test]
fn the_migration_says_a_version_is_never_updated() {
    // This is the load-bearing sentence of the whole design. If it ever leaves
    // the migration, the API's refusal to patch a template stops being backed
    // by anything.
    let schema = include_str!("../migrations/0098_ai_columns_provenance.sql");
    assert!(
        schema.contains("Nothing in this table is ever updated after insert except retired_at"),
        "0098 must keep stating that ai_prompt_version is immutable"
    );
    assert!(
        schema.contains("constraint ai_generation_uniq unique (ai_prompt_version_id, lead_id)"),
        "the (version, lead) uniqueness is what makes a resumed run free of \
         double-charging; it must stay"
    );
    assert!(
        schema.contains("ai_generation_skip_free_chk"),
        "a skipped row costing money is a state the database itself must refuse"
    );
    assert!(
        schema.contains("on delete restrict"),
        "ai_generation must pin its version: deleting the version that produced \
         a line would make the line unexplainable"
    );
}

#[test]
fn the_declared_constants_match_the_check_constraints_verbatim() {
    // Drift here is invisible until a runtime write fails against a constraint
    // the code believed it satisfied.
    let schema = include_str!("../migrations/0098_ai_columns_provenance.sql");
    for status in GENERATION_STATUSES {
        assert!(
            schema.contains(&format!("'{status}'")),
            "{status} is not in ai_generation_status_chk"
        );
    }
    for state in REVIEW_STATES {
        assert!(
            schema.contains(&format!("'{state}'")),
            "{state} is not in ai_generation_review_state_chk"
        );
    }
    for source in COST_SOURCES {
        assert!(
            schema.contains(&format!("'{source}'")),
            "{source} is not in ai_generation_cost_source_chk"
        );
    }
    for kind in FALLBACK_KINDS {
        assert!(
            schema.contains(&format!("'{kind}'")),
            "{kind} is not in ai_prompt_fallback_kind_chk"
        );
    }
}

#[test]
fn the_fallback_is_mandatory_in_the_schema_and_defaults_to_the_safe_one() {
    let schema = include_str!("../migrations/0098_ai_columns_provenance.sql");
    assert!(schema.contains("fallback_kind      text        not null default 'exclude_lead'"));
    assert!(
        schema.contains("(fallback_kind = 'exclude_lead') = (fallback_value is null)"),
        "a static fallback with no value would render an empty personalisation \
         slot into a prospect's inbox"
    );
}

// ── rendering ───────────────────────────────────────────────────────────────

#[test]
fn a_template_names_the_fields_it_could_not_fill() {
    let rendered = render(
        "Hi {{first_name}} at {{company_name}} — {{title}}",
        &facts(),
    );
    assert_eq!(rendered.text, "Hi Ada at Analytical Engines — ");
    assert_eq!(rendered.missing, vec!["title".to_owned()]);
}

#[test]
fn a_placeholder_is_never_left_half_substituted() {
    // The failure this rules out: a partial substitution that reads as prose
    // and ships. Either the value goes in or the name comes back as missing.
    let rendered = render("{{first_name}}{{first_name}}", &facts());
    assert_eq!(rendered.text, "AdaAda");
    assert!(rendered.missing.is_empty());
}

#[test]
fn the_declared_placeholders_are_derived_from_the_template_not_typed_twice() {
    let names = template_placeholders("Hi {{first_name}} at {{company_name}}, {{first_name}}");
    // Deduplicated and in order of first appearance, so the API can show it as
    // an input-coverage line without post-processing.
    assert_eq!(
        names,
        vec!["first_name".to_owned(), "company_name".to_owned()]
    );
}

#[test]
fn a_missing_declared_input_is_caught_before_any_token_is_spent() {
    let declared = vec!["first_name".to_owned(), "title".to_owned()];
    let missing = missing_inputs(&declared, &facts());
    assert_eq!(missing, vec!["title".to_owned()]);
    // And the run plan turns that into a free skip rather than a call with a
    // blank in the prompt — see `ai_model_honesty.rs`.
    assert_eq!(review_state_for("skipped_no_input", true), "not_required");
}

// ── validators ──────────────────────────────────────────────────────────────

#[test]
fn a_validator_this_build_cannot_read_is_reported_rather_than_ignored() {
    // The dangerous version of this bug: the operator declares a guardrail, the
    // product silently drops it, and they believe the check is running.
    let declared = serde_json::json!([
        {"kind": "max_chars", "value": 200},
        {"kind": "telepathy"},
    ]);
    let set = parse_validators(&declared);
    assert_eq!(set.checks.len(), 1);
    assert_eq!(set.unrecognised, vec!["telepathy".to_owned()]);
}

#[test]
fn every_recognised_validator_catches_what_it_claims_to() {
    let declared = serde_json::json!([
        {"kind": "max_chars", "value": 10},
        {"kind": "min_chars", "value": 2},
        {"kind": "forbid", "value": "guarantee"},
        {"kind": "require_contains", "value": "ada"},
        {"kind": "single_line"},
        {"kind": "no_unrendered_placeholder"},
    ]);
    let set = parse_validators(&declared);
    assert_eq!(set.checks.len(), 6);
    assert!(set.unrecognised.is_empty());

    // A model that echoed the template back is the failure `no_unrendered_placeholder`
    // exists for, and it is not a hypothetical.
    let echoed = "Hi {{first_name}}";
    assert!(
        set.checks
            .iter()
            .any(|check| !check.passes(echoed) && check.name() == "no_unrendered_placeholder")
    );
}

#[test]
fn forbidding_a_word_is_case_insensitive() {
    // "We GUARANTEE results" is the same unprovable claim as "we guarantee
    // results", and a case-sensitive check is a check that does not work.
    let check = Validator::Forbid("guarantee".to_owned());
    assert!(!check.passes("We GUARANTEE results"));
    assert!(check.passes("We have references"));
}

// ── cost ────────────────────────────────────────────────────────────────────

#[test]
fn an_unpriced_call_is_marked_unpriced_and_not_marked_free() {
    // `none` and a zero are two different facts. Reporting the second as the
    // first is how a spend dashboard becomes a fiction.
    let line = price(&serde_json::json!({}), Some("usd"), "local-7b", 1_000, 500);
    assert_eq!(line.source, "none");
    assert!(line.amount.is_zero());
    assert!(line.currency.is_none());
}

#[test]
fn the_operators_own_rate_card_is_the_only_source_of_a_price() {
    let card = serde_json::json!({
        "local-7b": {"input_per_million": "1.50", "output_per_million": "6"},
    });
    let line = price(&card, Some("usd"), "local-7b", 2_000_000, 1_000_000);
    assert_eq!(line.source, "operator_rate_card");
    // 2M in at 1.50 + 1M out at 6 = 9. Exact decimal arithmetic, no float — a
    // total that drifts by a cent per thousand calls is a total nobody trusts.
    //
    // Compared numerically, not as a string. `Decimal` carries its scale, so the
    // result is `9.00` — right to the cent, and the correct thing to render for
    // money. Asserting `to_string() == "9"` pinned the formatting rather than the
    // value and failed on an answer that was exactly correct.
    assert_eq!(line.amount.normalize().to_string(), "9");
    assert_eq!(line.amount.to_string(), "9.00", "scale is kept for display");
}

#[test]
fn a_model_the_card_does_not_mention_is_unpriced_rather_than_guessed_at() {
    let card = serde_json::json!({
        "local-7b": {"input_per_million": "1", "output_per_million": "1"},
    });
    assert_eq!(
        price(&card, Some("usd"), "other-model", 10, 10).source,
        "none"
    );
}

// ── review ──────────────────────────────────────────────────────────────────

#[test]
fn only_output_can_be_pending_review() {
    // `pending` is the number a campaign preflight blocks on. Rows with nothing
    // to read in that queue make the number impossible to drive to zero.
    for status in ["skipped_no_input", "held_validator", "failed", "cancelled"] {
        assert_eq!(
            review_state_for(status, true),
            "not_required",
            "{status} has nothing for a human to approve"
        );
    }
    assert_eq!(review_state_for("ok", true), "pending");
}

#[test]
fn a_prompt_that_does_not_require_review_never_fills_the_queue() {
    assert_eq!(review_state_for("ok", false), "not_required");
}

// ── grounding ───────────────────────────────────────────────────────────────

#[test]
fn no_brief_grounds_nothing_and_the_run_says_so() {
    assert!(brief_context(None).is_none());
}

// ── caps ────────────────────────────────────────────────────────────────────

// The relationship between `MAX_PREVIEW_ROWS` and `MAX_GENERATE_ROWS` is
// asserted where they are declared, in `services::ai`. Both are literals the
// compiler folds, so as a runtime test this could never fail — it reported that
// the file had been read, not that the caps were sane. `const _: () = assert!(…)`
// fails the build instead, and cannot be skipped or filtered out of a run.

// ── live database ───────────────────────────────────────────────────────────

/// Every query in the AI repository, run against the real schema.
///
/// No fixtures: each one is scoped to a workspace that does not exist, so the
/// result is empty and what is being asserted is that **Postgres accepts the
/// statement** — every column name, every cast, every keyset predicate. A
/// mistyped column in a `select` list is otherwise invisible until a production
/// request hits it.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[expect(
    clippy::too_many_lines,
    reason = "a flat inventory of every AI query is the point: splitting it into themed \
              halves would let a query be dropped from one half without the count changing, \
              and the whole value here is that the list is exhaustive and reviewable at once"
)]
async fn every_ai_query_is_accepted_by_the_real_schema() {
    use tp_db::repo::{ai_prompt, brief};

    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");
    let now = chrono::Utc::now();

    let prompt = tp_domain::ids::AiPromptId::new();

    assert!(
        ai_prompt::list_prompts(&mut conn, workspace, false, None, 10)
            .await
            .expect("list_prompts is legal SQL")
            .is_empty()
    );
    assert!(
        ai_prompt::list_prompts(
            &mut conn,
            workspace,
            true,
            Some((now, tp_domain::ids::AiPromptId::new())),
            10,
        )
        .await
        .expect("the keyset predicate is legal SQL")
        .is_empty()
    );
    assert!(
        ai_prompt::find_prompt(&mut conn, workspace, prompt)
            .await
            .expect("find_prompt is legal SQL")
            .is_none()
    );
    assert!(
        ai_prompt::list_versions(&mut conn, workspace, prompt, Some(3), 10)
            .await
            .expect("list_versions is legal SQL")
            .is_empty()
    );
    assert!(
        ai_prompt::find_version_by_number(&mut conn, workspace, prompt, 1)
            .await
            .expect("find_version_by_number is legal SQL")
            .is_none()
    );
    assert!(
        ai_prompt::list_generations(
            &mut conn,
            workspace,
            Some(prompt),
            Some("ok"),
            Some("pending"),
            Some((now, tp_domain::ids::AiGenerationId::new())),
            10,
        )
        .await
        .expect("list_generations is legal SQL")
        .is_empty()
    );
    assert!(
        ai_prompt::prompt_usage(&mut conn, workspace, prompt)
            .await
            .expect("the usage aggregate is legal SQL")
            .is_empty()
    );
    assert_eq!(
        ai_prompt::unreviewed_count(&mut conn, workspace, prompt)
            .await
            .expect("the preflight count is legal SQL"),
        0
    );
    assert!(
        ai_prompt::list_llm_providers(&mut conn, workspace)
            .await
            .expect("the provider read is legal SQL")
            .is_empty()
    );
    assert!(
        ai_prompt::resolve_llm_provider(&mut conn, workspace, None, now)
            .await
            .expect("provider resolution is legal SQL")
            .is_none(),
        "a workspace with no configured provider resolves to none, which is the \
         state of every fresh install"
    );
    assert!(
        brief::list(
            &mut conn,
            workspace,
            true,
            Some((now, tp_domain::ids::BriefId::new())),
            10
        )
        .await
        .expect("brief listing is legal SQL")
        .is_empty()
    );
    assert!(
        brief::find_default(&mut conn, workspace)
            .await
            .expect("the default-brief lookup is legal SQL")
            .is_none()
    );
}
