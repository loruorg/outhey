//! The one property a filter builder cannot be allowed to break: **what the
//! API gives back must be the filter it was given**.
//!
//! A segment is a saved question. If saving it changes it — drops a `cast`,
//! reorders a group, coerces a number to a string — then the count the operator
//! previewed is not the count the segment produces, and the campaign that
//! subscribes to it mails the wrong people. Nothing else in the system would
//! notice; the segment would still run, still return rows, and still look
//! right.
//!
//! So this file asserts the round-trip at the level where it can actually be
//! checked: `CompiledFilter` derives `PartialEq` for exactly this, and two
//! trees that compile to the same SQL fragment *and* the same bind list are the
//! same filter no matter what their JSON looks like.
//!
//! **No database.** Compilation is pure — the compiler resolves fields against
//! a closed table and emits `%%n%%` markers, so every assertion here runs with
//! nothing listening on 5432.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_db::repo::segment::{
    self, CompiledFilter, FilterError, FilterNode, MAX_FILTER_CONDITIONS, MAX_FILTER_DEPTH,
};

/// Parse a wire-shaped filter exactly as `POST /segments` does.
fn parse(json: &serde_json::Value) -> FilterNode {
    serde_json::from_value(json.clone()).expect("a filter tree")
}

/// What the service stores: the canonical serialization of the *parsed* tree,
/// not the bytes the client sent.
fn stored(node: &FilterNode) -> serde_json::Value {
    serde_json::to_value(node).expect("a filter tree serializes")
}

fn compile(node: &FilterNode) -> CompiledFilter {
    segment::compile(node).expect("the tree compiles")
}

/// Save it, read it back, run it — and get the same query.
fn assert_round_trips(wire: &serde_json::Value) {
    let sent = parse(wire);
    let on_save = compile(&sent);

    let row = stored(&sent);
    let read_back = parse(&row);
    let on_read = compile(&read_back);

    assert_eq!(
        on_save, on_read,
        "the saved filter must compile to the filter that was given:\n  sent:   {wire}\n  stored: {row}"
    );
}

/// The trees a real builder produces, including the documented example.
fn corpus() -> Vec<serde_json::Value> {
    vec![
        // design-api.md §4.11.4, verbatim.
        serde_json::json!({
            "op": "and",
            "conditions": [
                { "field": "email_status", "op": "in", "value": ["valid", "catch_all"] },
                { "op": "or", "conditions": [
                    { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" },
                    { "field": "title", "op": "icontains", "value": "growth" } ] },
                { "field": "engagement.replied", "op": "eq", "value": false },
                { "field": "last_contacted_at", "op": "before", "value": "2026-06-01T00:00:00Z" }
            ]
        }),
        // A bare condition, with no wrapping group at all.
        serde_json::json!({ "field": "company_name", "op": "starts_with", "value": "Acme" }),
        // Null checks, which carry no operand.
        serde_json::json!({
            "op": "and",
            "conditions": [
                { "field": "phone", "op": "is_null" },
                { "field": "linkedin_url", "op": "is_not_null" }
            ]
        }),
        // A date cast on a string-valued custom field.
        serde_json::json!({
            "field": "custom_fields.renewal_date", "op": "after",
            "value": "2026-01-01T00:00:00Z", "cast": "date"
        }),
        // Booleans through the `engagement.*` and derived-flag surfaces.
        serde_json::json!({
            "op": "or",
            "conditions": [
                { "field": "suppressed", "op": "eq", "value": true },
                { "field": "in_campaign", "op": "eq", "value": false },
                { "field": "paused", "op": "eq", "value": true }
            ]
        }),
        // A uuid-array containment and a range.
        serde_json::json!({
            "op": "and",
            "conditions": [
                { "field": "list_ids", "op": "in",
                  "value": ["0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10"] },
                { "field": "employee_count", "op": "between", "value": [50, 500] }
            ]
        }),
        // Maximum legal nesting: four levels, which must survive intact.
        serde_json::json!({
            "op": "and",
            "conditions": [{ "op": "or", "conditions": [{ "op": "and", "conditions": [
                { "field": "country", "op": "eq", "value": "PT" }
            ]}]}]
        }),
    ]
}

#[test]
fn every_shape_a_builder_produces_survives_a_save() {
    for wire in corpus() {
        assert_round_trips(&wire);
    }
}

#[test]
fn the_canonical_form_is_a_fixed_point() {
    // Saving twice must not drift. A form that changed on each save would still
    // pass a single round-trip and would rot over a week of edits.
    for wire in corpus() {
        let once = stored(&parse(&wire));
        let twice = stored(&parse(&once));
        assert_eq!(once, twice, "canonicalisation must be idempotent: {wire}");
    }
}

#[test]
fn members_the_compiler_never_saw_are_not_stored() {
    // A client that sends decoration alongside the tree gets it dropped at
    // parse time. Storing it would mean the row contained something the
    // compiler had no opinion about, and a later reader could not tell whether
    // it mattered.
    let wire = serde_json::json!({
        "field": "title", "op": "icontains", "value": "growth",
        "label": "Job title contains growth", "ui_colour": "#1a2b3c"
    });
    let row = stored(&parse(&wire));
    assert!(row.get("label").is_none());
    assert!(row.get("ui_colour").is_none());
    assert_round_trips(&wire);
}

#[test]
fn an_absent_cast_and_an_explicit_null_cast_are_the_same_filter() {
    // The canonical form writes `"cast": null` where the client omitted it.
    // Those must not be two different filters, or a save would look like an
    // edit in any client that diffs the JSON.
    let omitted = parse(&serde_json::json!({
        "field": "title", "op": "eq", "value": "Head of Growth"
    }));
    let explicit = parse(&serde_json::json!({
        "field": "title", "op": "eq", "value": "Head of Growth", "cast": null
    }));
    assert_eq!(compile(&omitted), compile(&explicit));
    assert_eq!(stored(&omitted), stored(&explicit));
}

#[test]
fn a_different_filter_compiles_differently() {
    // The guard on the guard: if `CompiledFilter`'s `PartialEq` were vacuous —
    // comparing nothing, or only the condition count — every assertion above
    // would pass while the round-trip was broken.
    let one = compile(&parse(&serde_json::json!({
        "field": "title", "op": "eq", "value": "Head of Growth"
    })));
    let other_value = compile(&parse(&serde_json::json!({
        "field": "title", "op": "eq", "value": "Head of Sales"
    })));
    let other_field = compile(&parse(&serde_json::json!({
        "field": "company_name", "op": "eq", "value": "Head of Growth"
    })));
    let other_op = compile(&parse(&serde_json::json!({
        "field": "title", "op": "neq", "value": "Head of Growth"
    })));
    assert_ne!(one, other_value, "the operand is part of the filter");
    assert_ne!(one, other_field, "the field is part of the filter");
    assert_ne!(one, other_op, "the operator is part of the filter");
}

#[test]
fn a_cast_changes_the_compiled_filter() {
    // `cast` is the member most likely to be dropped by a lossy round-trip,
    // because it is optional and absent from most trees. It changes the SQL, so
    // losing it would silently turn a numeric comparison into a lexical one —
    // where "9" is greater than "70".
    let with_cast = compile(&parse(&serde_json::json!({
        "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number"
    })));
    let without_cast = compile(&parse(&serde_json::json!({
        "field": "custom_fields.icp_score", "op": "gte", "value": "70"
    })));
    assert_ne!(
        with_cast, without_cast,
        "a numeric cast and a lexical comparison are different questions"
    );
}

#[test]
fn the_stated_bounds_are_refused_by_name_rather_than_run_slowly() {
    // Five levels of nesting.
    let mut deep = serde_json::json!({ "field": "title", "op": "is_null" });
    for _ in 0..=MAX_FILTER_DEPTH {
        deep = serde_json::json!({ "op": "and", "conditions": [deep] });
    }
    assert_eq!(
        segment::compile(&parse(&deep)).expect_err("too deep"),
        FilterError::TooDeep
    );

    // One condition over the leaf bound.
    let conditions: Vec<serde_json::Value> = (0..=MAX_FILTER_CONDITIONS)
        .map(|_| serde_json::json!({ "field": "title", "op": "is_null" }))
        .collect();
    let wide = serde_json::json!({ "op": "and", "conditions": conditions });
    assert_eq!(
        segment::compile(&parse(&wide)).expect_err("too many"),
        FilterError::TooManyConditions
    );
}

#[test]
fn a_field_outside_the_closed_table_never_reaches_sql() {
    // The property that makes an operator-authored tree safe to accept from a
    // request body: an unresolved name is an error, never interpolated text.
    for name in [
        "astrology_sign",
        "password_hash",
        "id; drop table lead",
        "custom_fields.Uppercase",
        "engagement.telepathy",
    ] {
        let wire = serde_json::json!({ "field": name, "op": "is_null" });
        let error = segment::compile(&parse(&wire)).expect_err("unknown field");
        assert!(
            matches!(error, FilterError::UnknownField(ref reported) if reported == name),
            "`{name}` must be reported as an unknown field, got {error:?}"
        );
    }
}

#[test]
fn every_operand_becomes_a_bind_not_a_literal() {
    // A round-trip that preserved the *tree* but inlined operands would still
    // pass the equality assertions above while being an injection surface. The
    // compiled fragment must carry markers and no operand text.
    let compiled = compile(&parse(&serde_json::json!({
        "op": "and",
        "conditions": [
            { "field": "company_name", "op": "eq", "value": "O'Brien'; drop table lead; --" },
            { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" }
        ]
    })));
    let (sql, binds) = compiled.renumbered(0);
    assert!(
        !sql.contains("drop table"),
        "an operand must never appear in the fragment: {sql}"
    );
    assert_eq!(binds.len(), compiled.bind_count());
    assert!(compiled.bind_count() >= 2);
}
