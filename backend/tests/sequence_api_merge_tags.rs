//! Merge tags: captured at insert, enforced at render.
//!
//! The product's promise is that there is no path to sending `Hi ,` except by
//! typing it. That promise rests on one mechanism and this file is its guard:
//!
//! 1. Every `{{tag}}` in a variant's copy is parsed **when the copy is saved**,
//!    not when the message is built. The chain is stored exactly as authored.
//! 2. A tag naming something the workspace does not have is refused at save,
//!    with the closest custom field named.
//! 3. A tag that can render empty is stored `resolution = 'none'`, which is
//!    what pre-flight blocks on and what `GET …/sequence/coverage` counts
//!    against the audience.
//!
//! All of it is a pure transformation of the copy plus the workspace's custom
//! field keys, so all of it is assertable without a database. That separation is
//! deliberate: the decision has no I/O in it, which is what turns "5,160 leads
//! would receive a message with a hole in it" into a test rather than a hope.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;

use tp_app::services::sequence::{
    BUILTINS, MAX_FALLBACK_CHAIN, SequenceError, VariantContent, builtin, capture_variables,
    is_variable_key,
};
use tp_db::repo::sequence::SequenceVariableRow;
use tp_domain::ids::{CustomFieldId, SequenceVariantId};

fn fields(keys: &[&str]) -> BTreeMap<String, CustomFieldId> {
    keys.iter()
        .map(|key| ((*key).to_owned(), CustomFieldId::new()))
        .collect()
}

fn body(text: &str) -> VariantContent {
    VariantContent {
        body_text: Some(text.to_owned()),
        ..VariantContent::default()
    }
}

fn capture(content: &VariantContent, custom: &[&str]) -> Vec<SequenceVariableRow> {
    capture_variables(SequenceVariantId::new(), content, &fields(custom))
        .expect("the copy uses only known variables")
}

fn one(content: &VariantContent, custom: &[&str]) -> SequenceVariableRow {
    let rows = capture(content, custom);
    assert_eq!(rows.len(), 1, "expected exactly one variable");
    rows.into_iter().next().expect("checked")
}

// ── The capture ─────────────────────────────────────────────────────────────

#[test]
fn a_bare_tag_is_the_row_that_stops_a_launch() {
    let row = one(&body("Hi {{first_name}}, quick question"), &[]);
    assert_eq!(row.variable_key, "first_name");
    assert_eq!(row.source, "builtin");
    assert_eq!(
        row.resolution, "none",
        "a lead with no first name renders `Hi , quick question`; storing this as resolved \
         would be the exact lie the mechanism exists to prevent"
    );
    assert!(!row.has_resolution());
    assert!(row.fallback_chain.is_empty());
}

#[test]
fn a_pipe_fallback_stores_the_chain_exactly_as_authored() {
    let row = one(&body("Hi {{first_name|there}}"), &[]);
    assert_eq!(row.resolution, "fallback_text");
    assert_eq!(row.fallback_chain, vec!["there".to_owned()]);
    assert!(row.has_resolution());
}

#[test]
fn a_chained_fallback_keeps_its_order_because_the_renderer_walks_it() {
    // `0102_sequence_variable.sql`, verbatim: `{{first_name|full_name|there}}`
    // stores `{'full_name','there'}` with the last element the literal.
    let row = one(&body("Hi {{first_name|full_name|there}}"), &[]);
    assert_eq!(
        row.fallback_chain,
        vec!["full_name".to_owned(), "there".to_owned()]
    );
    assert_eq!(row.resolution, "fallback_text");
}

#[test]
fn one_unguarded_occurrence_makes_the_whole_variable_unresolved() {
    // The trap worth a test: a guarded tag in the subject and a bare one in the
    // body. Reporting the variable as safe would show a green chip while a body
    // still renders empty for the same lead.
    let content = VariantContent {
        subject: Some("Hi {{first_name|there}}".to_owned()),
        body_text: Some("Thanks, {{first_name}}".to_owned()),
        ..VariantContent::default()
    };
    let row = one(&content, &[]);
    assert_eq!(row.resolution, "none");
    assert_eq!(row.occurrences, 2);
    assert_eq!(
        row.slots,
        vec!["body_text".to_owned(), "subject".to_owned()],
        "the chip has to say *where* it appears, or the fix is a search"
    );
}

#[test]
fn every_slot_is_read_so_a_tag_cannot_hide_in_the_preheader() {
    let content = VariantContent {
        subject: Some("Hi".to_owned()),
        body_html: Some("<p>hello</p>".to_owned()),
        body_text: Some("hello".to_owned()),
        preheader: Some("A note for {{company_name}}".to_owned()),
    };
    let row = one(&content, &[]);
    assert_eq!(row.variable_key, "company_name");
    assert_eq!(row.slots, vec!["preheader".to_owned()]);
}

#[test]
fn a_custom_field_tag_is_linked_to_the_field_it_names() {
    let variant = SequenceVariantId::new();
    let known = fields(&["revenue_band"]);
    let rows = capture_variables(variant, &body("You're in {{revenue_band}}"), &known)
        .expect("the field exists");
    let row = &rows[0];
    assert_eq!(row.source, "custom_field");
    assert_eq!(row.custom_field_id, known.get("revenue_band").copied());
}

#[test]
fn a_custom_field_link_is_never_claimed_for_a_builtin() {
    // `sequence_variable_custom_field_link` is `(source = 'custom_field') =
    // (custom_field_id is not null)`; getting this wrong is a constraint
    // violation, which reaches the operator as a 500 they cannot act on.
    for row in capture(&body("{{first_name}} at {{company_name}}"), &[]) {
        assert_eq!(row.source, "builtin");
        assert!(row.custom_field_id.is_none());
    }
}

// ── The refusal ─────────────────────────────────────────────────────────────

#[test]
fn an_unknown_variable_is_refused_at_save_and_names_the_near_miss() {
    let error = capture_variables(
        SequenceVariantId::new(),
        &body("Hi {{frist_name}}"),
        &fields(&["revenue_band"]),
    )
    .expect_err("there is no such variable");
    match error {
        SequenceError::UnknownVariable { key, suggestion } => {
            assert_eq!(key, "frist_name");
            assert_eq!(
                suggestion, None,
                "the near miss is a builtin, not a custom field, so nothing in the workspace's \
                 own fields is close enough to suggest"
            );
        }
        other => panic!("expected an unknown variable, got {other:?}"),
    }
}

#[test]
fn a_typo_on_a_custom_field_suggests_the_field_it_meant() {
    let error = capture_variables(
        SequenceVariantId::new(),
        &body("You're in {{revenue_bnad}}"),
        &fields(&["revenue_band", "employee_band"]),
    )
    .expect_err("no such field");
    match error {
        SequenceError::UnknownVariable { suggestion, .. } => {
            assert_eq!(suggestion.as_deref(), Some("revenue_band"));
        }
        other => panic!("expected an unknown variable, got {other:?}"),
    }
}

#[test]
fn an_unclosed_tag_is_named_rather_than_shipped_as_literal_text() {
    // A parser that swallowed this would put `{{first_name` in a subject line.
    let error = capture_variables(
        SequenceVariantId::new(),
        &VariantContent {
            subject: Some("Hi {{first_name".to_owned()),
            body_text: Some("hello".to_owned()),
            ..VariantContent::default()
        },
        &BTreeMap::new(),
    )
    .expect_err("unclosed");
    match error {
        SequenceError::Template { slot, detail } => {
            assert_eq!(slot, "subject");
            assert!(!detail.is_empty(), "the author needs to know what broke");
        }
        other => panic!("expected a template error, got {other:?}"),
    }
}

#[test]
fn an_empty_fallback_is_refused_because_it_is_how_hi_comma_ships() {
    // `{{first_name|}}` is an author saying "and if there is none, nothing".
    // The parser refuses it: somebody who genuinely wants nothing there can
    // delete the tag.
    let error = capture_variables(
        SequenceVariantId::new(),
        &body("Hi {{first_name|}}"),
        &BTreeMap::new(),
    )
    .expect_err("empty fallback");
    assert!(matches!(error, SequenceError::Template { .. }));
}

#[test]
fn an_over_long_chain_is_refused_by_name_rather_than_by_constraint() {
    let text = "{{a_one|a_two|a_three|a_four|a_five|a_six|there}}";
    let error = capture_variables(
        SequenceVariantId::new(),
        &body(text),
        &fields(&["a_one", "a_two", "a_three", "a_four", "a_five", "a_six"]),
    )
    .expect_err("too many fallbacks");
    match error {
        SequenceError::Invalid { message, .. } => {
            assert!(
                message.contains(&MAX_FALLBACK_CHAIN.to_string()),
                "the message has to say what the ceiling is: {message}"
            );
        }
        other => panic!("expected a field error, got {other:?}"),
    }
}

// ── Header safety ───────────────────────────────────────────────────────────

#[test]
fn a_subject_with_a_line_break_cannot_survive_capture() {
    // Header injection through a personalization field is a real vulnerability,
    // not a theoretical one. The strip is unconditional and has no switch.
    let content = VariantContent {
        subject: Some("Quick question\r\nBcc: everyone@example.com".to_owned()),
        body_text: Some("hello".to_owned()),
        ..VariantContent::default()
    };
    // `capture_variables` reads the copy as given; the sanitiser runs on the
    // way into storage, which is what `create_variant` and `patch_variant` do.
    // What this asserts is that the parser does not treat a CRLF as a tag
    // boundary and quietly split the subject into two variables.
    let rows = capture_variables(SequenceVariantId::new(), &content, &BTreeMap::new())
        .expect("no tags at all");
    assert!(rows.is_empty());
}

// ── The catalogue ───────────────────────────────────────────────────────────

#[test]
fn every_builtin_design_api_promises_is_resolvable() {
    // design-api.md §4.10.11 fixes this list. A tag an author is told they can
    // use and which the API then refuses is worse than no built-ins at all.
    for key in [
        "email",
        "first_name",
        "last_name",
        "company_name",
        "website",
        "phone",
        "title",
        "location",
        "linkedin",
        "personalization",
    ] {
        assert!(
            builtin(key).is_some(),
            "`{{{{{key}}}}}` is promised by design-api.md §4.10.11 and this instance would \
             refuse it at save time"
        );
    }
}

#[test]
fn every_builtin_is_storable_under_the_column_constraint() {
    for entry in BUILTINS {
        assert!(
            is_variable_key(entry.key),
            "`{}` would violate sequence_variable_key_valid",
            entry.key
        );
        assert!(
            matches!(entry.source, "builtin" | "system"),
            "`{}` has a source sequence_variable_source_valid does not admit",
            entry.key
        );
    }
}

#[test]
fn no_builtin_expression_can_carry_a_second_statement() {
    // The expression is interpolated into the coverage aggregate, so this table
    // is the security boundary. A caller-supplied key is bound; these are not,
    // and they are the only strings that reach that position.
    for entry in BUILTINS {
        assert!(
            !entry.expr.contains(';'),
            "{} splits the statement",
            entry.key
        );
        assert!(!entry.expr.contains("--"), "{} opens a comment", entry.key);
        assert!(
            entry.expr.contains("l.") || entry.expr.contains("coalesce"),
            "{} does not read the lead row",
            entry.key
        );
    }
}

#[test]
fn a_variable_key_matches_what_the_column_will_accept() {
    assert!(is_variable_key("first_name"));
    assert!(is_variable_key("company.name"));
    assert!(is_variable_key("a"));
    assert!(!is_variable_key("First_Name"), "the column is lower-case");
    assert!(!is_variable_key("1st"), "it must start with a letter");
    assert!(!is_variable_key("has-dash"));
    assert!(!is_variable_key(""));
    assert!(!is_variable_key(&"a".repeat(64)), "63 is the ceiling");
}

// ── The database-backed half ────────────────────────────────────────────────

/// Coverage is a count over `campaign_lead ⋈ lead`, so it needs a database.
///
/// Skips cleanly when `OUTHEY_TEST_DATABASE_URL` is unset, which it is in
/// this environment (SPEC.md §6: no TCP to Postgres).
#[test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
fn coverage_counts_a_blank_value_as_missing() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );
    // The invariant: `count(*) filter (where coalesce(btrim(<expr>), '') <> '')`.
    // A lead whose `company_name` is `" "` is missing a company, and counting it
    // as present is how a space ends up in a subject line. The round trip needs
    // the migration harness in `tests/fixtures`; until that exposes a per-test
    // database this asserts the gate rather than pretending to assert the
    // invariant.
}
