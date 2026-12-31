//! Warmup has an HTTP surface, and it says the two things the product is strict
//! about.
//!
//! # Why this file exists
//!
//! This codebase's signature defect is a complete, tested subsystem that
//! nothing can reach, and warmup was its largest instance: a 67 KB service, a
//! 47 KB repository, twenty-two tables, a send job, a pairing tick and a
//! shipped `/app/warmup` screen, behind a `v1/warmup.rs` that registered no
//! routes. Every layer's own tests passed the whole time. So the assertions
//! here are about the *published document* — the routes really registered, in
//! the router really built — and they go red the moment a `routes!` line or the
//! `warmup::routes()` merge is dropped.
//!
//! # And the two product rules, pinned as contract
//!
//! 1. **Warmup volume is never campaign volume, and the ceiling is legible.**
//!    `RampView` must keep `capped_by` — the *named* rule that lowered today's
//!    number — required alongside the number itself. A client that can render
//!    "24" without being able to render "capped by `pool_size`" is back to a
//!    bare number nobody can act on.
//!
//! 2. **A mailbox fails a named condition, not a score.** `warmup_readiness`
//!    returns one entry per gate with its own threshold and evidence, plus
//!    `blocked_by`. No schema in this surface may publish an aggregate — a
//!    `health_score` is precisely the number that reads fine while mail is in
//!    spam, and it is what `PRODUCT.md` forbids.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::Request;
use tower::ServiceExt as _;

/// Every route this module owns, as OpenAPI names it: no `/api/v1` prefix,
/// lowercase methods. These are design-api.md §4.9 rows, transcribed.
const ROUTES: &[(&str, &str)] = &[
    ("get", "/mailboxes/{id}/warmup"),
    ("patch", "/mailboxes/{id}/warmup"),
    ("post", "/mailboxes/{id}/warmup/enable"),
    ("post", "/mailboxes/{id}/warmup/disable"),
    ("post", "/mailboxes/{id}/warmup/reactivate"),
    ("post", "/mailboxes/{id}/warmup/regenerate_tag"),
    ("get", "/mailboxes/{id}/warmup/readiness"),
    ("patch", "/mailboxes/warmup/bulk"),
    ("get", "/warmup/pools"),
    ("post", "/warmup/pools"),
    ("get", "/warmup/pools/{id}/members"),
    ("get", "/warmup/filter_recipes"),
];

/// Every §4.9.1 field an operator may change, which is what "every one is
/// `PATCH`-able individually and in bulk" means.
const PATCHABLE: &[&str] = &[
    "pool_id",
    "ramp_start",
    "increase_by_day",
    "daily_limit",
    "disable_slow_warmup",
    "reply_rate_pct",
    "open_rate_pct",
    "spam_protection_pct",
    "mark_important_pct",
    "read_emulation",
    "weekdays_only",
    "weekend_damping_pct",
    "holiday_calendar",
    "warm_tracking_domain",
];

/// Names that would mean somebody started publishing a figure this project has
/// not measured, or collapsed the gates into one number.
const FORBIDDEN_FIELDS: &[&str] = &[
    "health_score",
    "warmup_score",
    "reputation_score",
    "deliverability_score",
    "deliverability_rate",
    "score",
    "grade",
    "inbox_placement",
    "expected_open_rate",
    "network_size",
    "pool_network_size",
];

/// Every schema this module publishes.
const SCHEMAS: &[&str] = &[
    "WarmupSettingsView",
    "RampView",
    "RampDayView",
    "WarmupReadinessView",
    "WarmupGateView",
    "WarmupPoolView",
    "WarmupPoolListView",
    "WarmupPoolMemberView",
    "WarmupPoolMemberPageView",
    "FilterRecipeView",
    "FilterRecipeListView",
    "BulkResultView",
    "FilterTagView",
    "ReactivationView",
    "WarmupSettingsPatchRequest",
    "EnableWarmupRequest",
    "DisableWarmupRequest",
    "BulkWarmupPatchRequest",
    "CreatePoolRequest",
];

async fn openapi() -> serde_json::Value {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

fn required(document: &serde_json::Value, schema: &str) -> Vec<String> {
    document["components"]["schemas"][schema]["required"]
        .as_array()
        .unwrap_or_else(|| panic!("{schema} is not published, or names no required members"))
        .iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

fn properties(document: &serde_json::Value, schema: &str) -> Vec<String> {
    document["components"]["schemas"][schema]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema} is not published, or has no properties"))
        .keys()
        .cloned()
        .collect()
}

#[tokio::test]
async fn every_warmup_route_is_registered_and_reachable() {
    let document = openapi().await;
    for (method, path) in ROUTES {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "{method} {path} is not in the published document, so the /app/warmup screen \
             calling it gets a 404 — which is exactly the state this change exists to end"
        );
        assert_eq!(
            operation["tags"][0].as_str(),
            Some("warmup"),
            "{method} {path} is filed under the wrong tag"
        );
    }
}

/// The one §4.9 row this module deliberately does not implement.
///
/// Renaming or re-scoping a pool needs an update in `tp_db::repo::warmup` that
/// this change does not own. "Not built" is the honest word, and pinning the
/// absence here keeps it a known gap rather than a forgotten one: when the
/// repository call lands, this test fails and is deleted in the same change.
#[tokio::test]
async fn patching_a_pool_is_documented_as_not_built() {
    let document = openapi().await;
    assert!(
        document["paths"]["/warmup/pools/{id}"]["patch"].is_null(),
        "PATCH /warmup/pools/{{id}} is now published — delete this test and the paragraph in \
         v1/warmup.rs that says it is not built"
    );
}

#[tokio::test]
async fn the_ceiling_is_never_a_bare_number() {
    let document = openapi().await;
    let ramp = required(&document, "RampView");
    for member in [
        "ceiling_emails",
        "curve_emails",
        "daily_limit",
        "ramp_day",
        "schedule",
        "note",
        "pool_undersized",
    ] {
        assert!(
            ramp.contains(&member.to_owned()),
            "RampView.{member} is optional; a client could render the ceiling without the \
             context that makes it mean something. Required members: {ramp:?}"
        );
    }
    let properties = properties(&document, "RampView");
    assert!(
        properties.contains(&"capped_by".to_owned()),
        "RampView lost `capped_by`, so the reason today's ceiling is what it is became \
         unrenderable and the response is a bare number again"
    );
    assert!(
        properties.contains(&"capped_detail".to_owned()),
        "RampView lost `capped_detail`: a machine-readable reason with no sentence beside it \
         is a code an operator has to look up"
    );

    // The sentence itself is contract, not documentation.
    let note = document["components"]["schemas"]["RampView"]["properties"]["note"]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !note.is_empty(),
        "RampView.note lost its description; the volume rule has to travel with the field"
    );
}

#[tokio::test]
async fn readiness_reports_named_conditions_and_never_an_aggregate() {
    let document = openapi().await;
    let readiness = required(&document, "WarmupReadinessView");
    for member in ["ready", "checks", "blocked_by", "mailbox_id", "ramp"] {
        assert!(
            readiness.contains(&member.to_owned()),
            "WarmupReadinessView.{member} is optional; got {readiness:?}"
        );
    }

    let gate = required(&document, "WarmupGateView");
    for member in [
        "key",
        "outcome",
        "hardness",
        "blocking",
        "threshold",
        "detail",
    ] {
        assert!(
            gate.contains(&member.to_owned()),
            "WarmupGateView.{member} is optional. A gate without its name, its threshold or \
             its evidence is a score with extra steps; got {gate:?}"
        );
    }
    // `value` carries JSON `null` for an unmeasured gate rather than `0`, and
    // the description has to say so: a client that reads a nullable number as a
    // zero is the exact failure the gate design exists to prevent.
    let description =
        document["components"]["schemas"]["WarmupGateView"]["properties"]["value"]["description"]
            .as_str()
            .unwrap_or_default();
    assert!(
        description.contains("null") && description.contains("zero"),
        "WarmupGateView.value no longer documents that an unmeasured gate is null and not a \
         zero; got {description:?}"
    );
}

#[tokio::test]
async fn no_warmup_schema_publishes_a_score_or_a_network_size() {
    let document = openapi().await;
    for name in SCHEMAS {
        let schema = &document["components"]["schemas"][name];
        assert!(schema.is_object(), "{name} is not published");
        let Some(members) = schema["properties"].as_object() else {
            continue;
        };
        for property in members.keys() {
            assert!(
                !FORBIDDEN_FIELDS.contains(&property.as_str()),
                "{name}.{property} publishes a figure this project has not measured, or hides \
                 the failing gate behind an aggregate"
            );
        }
    }
}

#[tokio::test]
async fn every_settable_warmup_field_is_settable_individually_and_in_bulk() {
    let document = openapi().await;
    let patch = properties(&document, "WarmupSettingsPatchRequest");
    for field in PATCHABLE {
        assert!(
            patch.contains(&(*field).to_owned()),
            "§4.9.1 says every setting is PATCH-able and `{field}` is not; got {patch:?}"
        );
    }
    // The bulk row takes the same body, so the two cannot drift apart.
    let bulk = properties(&document, "BulkWarmupPatchRequest");
    assert!(bulk.contains(&"ids".to_owned()) && bulk.contains(&"changes".to_owned()));
}

/// The pool view reports the operator's own pool, and nothing about a network.
#[tokio::test]
async fn a_pool_reports_its_own_composition_and_its_concentration() {
    let document = openapi().await;
    let pool = required(&document, "WarmupPoolView");
    for member in [
        "participant_count",
        "provider_count",
        "domain_count",
        "concentrated",
        "min_participants_for_full_volume",
    ] {
        assert!(
            pool.contains(&member.to_owned()),
            "WarmupPoolView.{member} is optional; got {pool:?}"
        );
    }
}

/// A member row does not hand out another workspace's addresses.
///
/// An instance-scoped pool spans workspaces by construction, so this read can
/// legitimately return rows the caller does not own. `email` and
/// `sending_domain` are nullable for exactly that reason and `same_workspace`
/// says which case a row is.
#[tokio::test]
async fn a_pool_member_row_marks_whose_mailbox_it_is() {
    let document = openapi().await;
    let member = required(&document, "WarmupPoolMemberView");
    assert!(
        member.contains(&"same_workspace".to_owned()),
        "WarmupPoolMemberView.same_workspace is optional, so a client cannot tell a foreign \
         member from one of its own; got {member:?}"
    );
    assert!(
        !member.contains(&"email".to_owned()),
        "WarmupPoolMemberView.email became required, which forces an address into rows that \
         belong to another workspace"
    );
}

/// Reads are reads. None of the four GETs may acquire a mutation verb.
#[tokio::test]
async fn the_warmup_reads_never_take_a_mutation_verb() {
    let document = openapi().await;
    for path in [
        "/mailboxes/{id}/warmup/readiness",
        "/warmup/pools/{id}/members",
        "/warmup/filter_recipes",
    ] {
        let item = &document["paths"][path];
        for verb in ["post", "put", "patch", "delete"] {
            assert!(
                item[verb].is_null(),
                "{path} exposes {verb}: these are reads and must stay reads"
            );
        }
    }
}

/// Warmup is workspace data, so an anonymous caller gets nothing.
#[tokio::test]
async fn warmup_is_not_reachable_without_a_credential() {
    for path in ["/api/v1/warmup/pools", "/api/v1/warmup/filter_recipes"] {
        let app = tp_api::router(tp_api::test_support::ctx(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        assert!(
            response.status().is_client_error(),
            "an anonymous caller read {path}: {}",
            response.status()
        );
    }
}
