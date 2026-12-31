//! Lead identity, the filter language, and the send-time meaning of every
//! verification status — with no database.
//!
//! Everything asserted here is a decision the lead slice makes before, or
//! independently of, any query: how an address becomes a dedupe key, what the
//! filter compiler will and will not put into SQL, what the local verification
//! tier is allowed to conclude, and what each status does when the sender asks.
//! They are testable without Postgres because they were built as pure functions
//! over values, which is the same property that makes them auditable.
//!
//! The behaviour that genuinely needs a database — the grid's keyset paging,
//! the import ledger, the RLS boundary — is exercised by the repository layer's
//! own tests and by `import_reconciliation.rs`'s planner coverage.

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

use std::collections::BTreeSet;

use tp_app::jobs::lead_import::default_role_locals;
use tp_app::jobs::lead_verify::{
    EmailStatus, MxKnowledge, ProviderFailure, SendPolicy, SubStatus, local_verdict, send_policy,
};
use tp_db::repo::lead::{
    EMAIL_NORMALIZATION_VERSION, EmailProblem, LeadCursor, SortKey, SortOrder, WriteMode,
    host_of_website, identity_key, normalize_email, registrable_domain,
};
use tp_db::repo::segment::{
    self, Bind, FilterError, FilterNode, MAX_FILTER_CONDITIONS, MAX_FILTER_DEPTH,
};
use tp_db::repo::suppression::{drop_reason_for, is_unsuppressible};
use tp_domain::ids::LeadId;

// ─────────────────────────────────────────────────────────────────────────────
// Identity
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_dedupe_key_folds_case_and_nothing_else() {
    // design-schema.md, "Leads and data": lowercase both parts, **no** `+tag`
    // stripping and **no** dot folding — those are Gmail behaviours that merge
    // distinct mailboxes at every other provider. A tool that folded them
    // would silently discard real people from an import.
    let plain = normalize_email("jo@target.com").expect("valid");
    let shouty = normalize_email("JO@TARGET.COM").expect("valid");
    assert_eq!(plain.normalized, shouty.normalized);
    assert_eq!(plain.sha256, shouty.sha256);

    let tagged = normalize_email("jo+q3@target.com").expect("valid");
    let dotted = normalize_email("j.o@target.com").expect("valid");
    assert_ne!(tagged.normalized, plain.normalized);
    assert_ne!(dotted.normalized, plain.normalized);
}

#[test]
fn the_display_form_survives_normalisation() {
    // The grid shows what the operator typed; the index dedupes on the fold.
    let email = normalize_email("  Jo.Silva@Target.com ").expect("valid");
    assert_eq!(email.display, "Jo.Silva@Target.com");
    assert_eq!(email.normalized, "jo.silva@target.com");
    assert_eq!(email.domain, "target.com");
}

#[test]
fn the_normalisation_version_is_stamped_so_a_policy_change_is_detectable() {
    // A row carrying an older version is not wrong, it is differently
    // normalised — and the difference is discoverable precisely because the
    // number is on the row.
    assert_eq!(EMAIL_NORMALIZATION_VERSION, 1);
}

#[test]
fn every_refusal_carries_a_seeded_drop_reason() {
    for input in [
        "",
        "   ",
        "no-at-sign",
        "@target.com",
        "jo@",
        "jo doe@target.com",
        "jo@localhost",
    ] {
        let problem = normalize_email(input).expect_err("refused");
        assert_eq!(problem.drop_reason_code(), "EMAIL_SYNTAX", "for {input:?}");
    }
    assert_eq!(
        normalize_email(&format!("{}@target.com", "a".repeat(250))),
        Err(EmailProblem::TooLong)
    );
}

#[test]
fn company_domain_is_derivable_from_a_website_or_an_address() {
    // Company-level suppression and the per-recipient-company daily ceiling
    // both read `company_domain`; leaving it null weakens both silently.
    assert_eq!(
        host_of_website("https://www.target.com/careers?ref=x").as_deref(),
        Some("target.com")
    );
    assert_eq!(
        registrable_domain("mail.eu.target.co.uk").as_deref(),
        Some("target.co.uk")
    );
    assert_eq!(host_of_website("not a url"), None);
}

#[test]
fn a_lead_with_no_address_still_has_an_identity() {
    assert_eq!(
        identity_key(Some("urn:li:person:ABC"), None, None).as_deref(),
        Some("urn:li:person:abc")
    );
    assert_eq!(
        identity_key(None, Some("  Jo   Silva "), Some("Target.com")).as_deref(),
        Some("jo silva|target.com")
    );
    // Neither a URN nor a name-plus-company means no identity, which the import
    // planner reports as MISSING_REQUIRED rather than inventing one.
    assert_eq!(identity_key(None, Some("Jo Silva"), None), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// The grid
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_cursor_names_the_sort_it_was_minted_for() {
    // Replaying a cursor against a different sort must be an error, never a
    // silently wrong page.
    let cursor = LeadCursor {
        sort: SortKey::CompanyName,
        order: SortOrder::Asc,
        value: Some("Target Co".to_owned()),
        id: LeadId::new(),
    };
    let round_tripped = LeadCursor::parse(&cursor.to_token()).expect("round trips");
    assert_eq!(round_tripped.sort, SortKey::CompanyName);
    assert_eq!(round_tripped.order, SortOrder::Asc);
    assert_eq!(round_tripped.id, cursor.id);
    assert_eq!(LeadCursor::parse("../../etc/passwd"), None);
}

#[test]
fn every_offered_sort_is_backed_by_a_named_index() {
    for sort in [
        SortKey::CreatedAt,
        SortKey::Email,
        SortKey::CompanyName,
        SortKey::LastContactedAt,
    ] {
        // The index names are the ones 0091_lead.sql creates. A sort with no
        // index behind it is a sequential scan on a table with millions of rows.
        assert!(
            [
                "lead_grid_created_idx",
                "lead_grid_email_idx",
                "lead_grid_company_idx",
                "lead_grid_last_contacted_idx",
            ]
            .contains(&sort.index_name()),
            "{}",
            sort.index_name()
        );
    }
}

#[test]
fn the_write_modes_are_exactly_the_schemas_vocabulary() {
    assert_eq!(WriteMode::parse("skip"), Some(WriteMode::Skip));
    assert_eq!(WriteMode::parse("fill_empty"), Some(WriteMode::FillEmpty));
    assert_eq!(
        WriteMode::parse("overwrite_mapped"),
        Some(WriteMode::OverwriteMapped)
    );
    assert_eq!(WriteMode::parse("nuke"), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// One filter language
// ─────────────────────────────────────────────────────────────────────────────

fn tree(json: serde_json::Value) -> FilterNode {
    serde_json::from_value(json).expect("a filter tree")
}

#[test]
fn the_documented_filter_example_compiles_to_bound_parameters() {
    let node = tree(serde_json::json!({
        "op": "and",
        "conditions": [
            { "field": "email_status", "op": "in", "value": ["valid", "catch_all"] },
            { "op": "or", "conditions": [
                { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" },
                { "field": "title", "op": "icontains", "value": "growth" } ] },
            { "field": "engagement.replied", "op": "eq", "value": false },
            { "field": "last_contacted_at", "op": "before", "value": "2026-06-01T00:00:00Z" }
        ]
    }));
    let compiled = segment::compile(&node).expect("compiles");
    // Five *leaf* conditions: the second entry is an `or` group of two.
    assert_eq!(compiled.conditions, 5);

    let (sql, binds) = compiled.renumbered(1);
    assert_eq!(binds.len(), 5);
    // Every operand is a parameter; none of them is in the SQL text.
    assert!(!sql.contains("growth"), "{sql}");
    assert!(!sql.contains("valid"), "{sql}");
    assert!(!sql.contains("%%"), "every marker is replaced: {sql}");
    assert!(sql.contains("::numeric"), "a cast custom field: {sql}");
}

#[test]
fn a_field_name_never_reaches_sql_as_caller_supplied_text() {
    for hostile in [
        "'; drop table lead; --",
        "email); delete from lead where (1=1",
        "custom_fields.'); drop table lead; --",
        "custom_fields.",
        "custom_fields.Bad-Key",
    ] {
        let node = tree(serde_json::json!({ "field": hostile, "op": "eq", "value": "x" }));
        assert!(
            matches!(segment::compile(&node), Err(FilterError::UnknownField(_))),
            "{hostile} must be refused by name"
        );
    }
}

#[test]
fn the_stated_filter_bounds_are_enforced_rather_than_run_slowly() {
    let mut deep = serde_json::json!({ "field": "title", "op": "eq", "value": "x" });
    for _ in 0..MAX_FILTER_DEPTH {
        deep = serde_json::json!({ "op": "and", "conditions": [deep] });
    }
    assert_eq!(segment::compile(&tree(deep)), Err(FilterError::TooDeep));

    let wide: Vec<serde_json::Value> = (0..=MAX_FILTER_CONDITIONS)
        .map(|_| serde_json::json!({ "field": "title", "op": "eq", "value": "x" }))
        .collect();
    assert_eq!(
        segment::compile(&tree(
            serde_json::json!({ "op": "and", "conditions": wide })
        )),
        Err(FilterError::TooManyConditions)
    );
}

#[test]
fn a_search_term_containing_like_metacharacters_searches_for_them() {
    let node = tree(serde_json::json!({
        "field": "company_name", "op": "icontains", "value": "50%_off"
    }));
    let compiled = segment::compile(&node).expect("compiles");
    let (_, binds) = compiled.renumbered(0);
    assert_eq!(binds, vec![Bind::Text("%50\\%\\_off%".to_owned())]);
}

#[test]
fn an_empty_group_is_refused_rather_than_matching_the_whole_workspace() {
    // A bulk delete scoped by a filter that silently matched everything is the
    // worst available failure here.
    let node = tree(serde_json::json!({ "op": "and", "conditions": [] }));
    assert_eq!(segment::compile(&node), Err(FilterError::EmptyGroup));
}

// ─────────────────────────────────────────────────────────────────────────────
// Verification, and what it means at send time
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_local_tier_never_claims_a_mailbox_exists() {
    let disposable: BTreeSet<String> = ["throwaway.example".to_owned()].into_iter().collect();
    let roles = default_role_locals();

    let ordinary = local_verdict(
        "jo@target.com",
        &disposable,
        &roles,
        MxKnowledge::Deliverable,
    );
    assert_eq!(ordinary.status, EmailStatus::Unknown);
    assert!(
        ordinary.needs_provider,
        "only a provider can say a mailbox exists; asserting `valid` locally would be an \
         invented result"
    );
}

#[test]
fn the_local_tier_decides_everything_it_honestly_can_for_free() {
    let disposable: BTreeSet<String> = ["throwaway.example".to_owned()].into_iter().collect();
    let roles = default_role_locals();

    for (address, mx, status, sub) in [
        (
            "not-an-address",
            MxKnowledge::Unknown,
            EmailStatus::Invalid,
            SubStatus::Syntax,
        ),
        (
            "jo@target.com",
            MxKnowledge::NoMailExchanger,
            EmailStatus::Invalid,
            SubStatus::NoMx,
        ),
        (
            "info@target.com",
            MxKnowledge::Deliverable,
            EmailStatus::Risky,
            SubStatus::Role,
        ),
        (
            "jo@throwaway.example",
            MxKnowledge::Deliverable,
            EmailStatus::Risky,
            SubStatus::Disposable,
        ),
    ] {
        let verdict = local_verdict(address, &disposable, &roles, mx);
        assert_eq!(verdict.status, status, "{address}");
        assert_eq!(verdict.sub_status, Some(sub), "{address}");
        assert!(!verdict.needs_provider, "{address} needed no provider");
    }
}

#[test]
fn every_status_has_a_documented_send_time_default_with_its_reason() {
    let cases = [
        (EmailStatus::Valid, None, SendPolicy::Sendable, true),
        (EmailStatus::Invalid, None, SendPolicy::Excluded, false),
        (
            EmailStatus::CatchAll,
            None,
            SendPolicy::CatchAllContract,
            true,
        ),
        (
            EmailStatus::Risky,
            Some(SubStatus::Role),
            SendPolicy::Excluded,
            false,
        ),
        (
            EmailStatus::Risky,
            Some(SubStatus::Disposable),
            SendPolicy::Excluded,
            false,
        ),
        (
            EmailStatus::Risky,
            Some(SubStatus::LowConfidence),
            SendPolicy::Excluded,
            false,
        ),
        (EmailStatus::Unknown, None, SendPolicy::Excluded, false),
        (
            EmailStatus::Unverified,
            None,
            SendPolicy::HeldPendingVerification,
            false,
        ),
    ];
    for (status, sub, expected, sendable) in cases {
        let (policy, reason) = send_policy(status, sub, true);
        assert_eq!(policy, expected, "{status:?}/{sub:?}");
        assert_eq!(policy.allows_send(), sendable, "{status:?}/{sub:?}");
        if policy != SendPolicy::Sendable {
            assert!(
                !reason.is_empty(),
                "{status:?} must be able to explain itself inline"
            );
        }
    }
}

#[test]
fn a_zero_provider_instance_warns_instead_of_refusing_to_send_forever() {
    // Holding every lead on an instance with no verification chain would be a
    // product that never sends. The behaviour differs and the reason says so.
    for status in [EmailStatus::Unverified, EmailStatus::Unknown] {
        let (policy, reason) = send_policy(status, None, false);
        assert_eq!(policy, SendPolicy::SendableWithWarning, "{status:?}");
        assert!(reason.contains("No verification provider is configured"));
    }
}

#[test]
fn an_excluded_lead_names_the_reason_it_was_held() {
    // Excluded never means deleted: the lead stays, filterable and exportable,
    // and the admission decision is as nameable as an import drop.
    assert_eq!(
        SendPolicy::Excluded.drop_reason_code(EmailStatus::Invalid),
        Some("VERIFY_INVALID")
    );
    assert_eq!(
        SendPolicy::Excluded.drop_reason_code(EmailStatus::Risky),
        Some("VERIFY_RISKY_HELD")
    );
    assert_eq!(
        SendPolicy::HeldPendingVerification.drop_reason_code(EmailStatus::Unverified),
        Some("VERIFY_UNKNOWN_HELD")
    );
    assert_eq!(
        SendPolicy::Sendable.drop_reason_code(EmailStatus::Valid),
        None
    );
}

#[test]
fn no_transient_provider_failure_is_ever_billable() {
    // `provider_call_no_cost_on_failure_chk` allows a cost only on `success`
    // and `not_found`. A billed timeout would be a silent charge.
    for failure in [
        ProviderFailure::RateLimited,
        ProviderFailure::QuotaExhausted,
        ProviderFailure::AuthFailed,
        ProviderFailure::Timeout,
        ProviderFailure::UpstreamError("503".to_owned()),
        ProviderFailure::Malformed,
        ProviderFailure::Cancelled,
    ] {
        assert!(
            !matches!(failure.outcome(), "success" | "not_found"),
            "{failure:?} must not be billable"
        );
    }
    assert_eq!(ProviderFailure::NotFound.outcome(), "not_found");
}

#[test]
fn only_an_operator_cancellation_stops_the_waterfall() {
    assert!(ProviderFailure::Timeout.advances_chain());
    assert!(ProviderFailure::AuthFailed.advances_chain());
    assert!(!ProviderFailure::Cancelled.advances_chain());
}

// ─────────────────────────────────────────────────────────────────────────────
// Suppression
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_recipients_own_decisions_cannot_be_reversed_by_the_operator() {
    assert!(is_unsuppressible("complaint"));
    assert!(is_unsuppressible("unsubscribe"));
    for reversible in [
        "hard_bounce",
        "manual",
        "role_address",
        "invalid_syntax",
        "domain_suppressed",
        "global_do_not_contact",
        "hostile_reply",
    ] {
        assert!(!is_unsuppressible(reversible), "{reversible}");
    }
}

#[test]
fn every_suppression_reason_maps_to_a_clickable_import_bucket() {
    assert_eq!(drop_reason_for("unsubscribe"), "SUPPRESSED_UNSUB");
    assert_eq!(drop_reason_for("complaint"), "SUPPRESSED_COMPLAINT");
    assert_eq!(drop_reason_for("hard_bounce"), "SUPPRESSED_BOUNCE");
    assert_eq!(drop_reason_for("manual"), "SUPPRESSED_BLOCKLIST");
    assert_eq!(drop_reason_for("hostile_reply"), "SUPPRESSED_BLOCKLIST");
}
