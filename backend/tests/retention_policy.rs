//! Retention: what the plan buys, what a workspace may change, and the three
//! things retention is never allowed to touch.
//!
//! Almost all of this runs with **no database in reach** — the assertions are
//! properties of the resolution rules, not of a fixture. The two tests that
//! genuinely need Postgres are at the bottom, gated on
//! `OUTHEY_TEST_DATABASE_URL`, and skip loudly when it is unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::jobs::registry::JobHandler as _;
use tp_app::jobs::retention::{JOB_KIND, RetentionPruneHandler, RetentionPruneTick, TICK_NAME};
use tp_app::scheduler::TickHandler as _;
use tp_app::services::retention::{
    EffectiveRetention, FEATURE_RETENTION_12M, FEATURE_RETENTION_24M, FEATURE_RETENTION_UNLIMITED,
    InstanceFloor, PROTECTED_TABLES, RetentionClass, RetentionSource, WorkspacePolicy,
    intervals_for, plan_retention_days, resolve,
};

fn class(key: &str, table: &str, method: &str, default_days: Option<i32>) -> RetentionClass {
    RetentionClass {
        key: key.to_owned(),
        description: String::new(),
        default_days,
        target_table: table.to_owned(),
        method: method.to_owned(),
        min_days: 1,
        tenant_editable: true,
        payload_column: None,
        time_column: Some("occurred_at".to_owned()),
        purged_at_column: None,
        pin_column: None,
    }
}

// ── The pricing table, as code ──────────────────────────────────────────────

#[test]
fn the_plan_ladder_matches_the_published_pricing_table() {
    // research-pricing.md §3.1, the "Data retention" row:
    //   Free 30 days | Growth 12 months | Scale 24 months | Enterprise unlimited
    let ladder = [
        (vec![], Some(30)),
        (vec![FEATURE_RETENTION_12M.to_owned()], Some(365)),
        (vec![FEATURE_RETENTION_24M.to_owned()], Some(730)),
        (vec![FEATURE_RETENTION_UNLIMITED.to_owned()], None),
    ];
    for (features, expected) in ladder {
        assert_eq!(
            plan_retention_days(&features),
            expected,
            "the ladder must match the published table exactly; {features:?} did not"
        );
    }
}

#[test]
fn a_workspace_with_no_entitlement_row_gets_the_free_ceiling_not_unlimited() {
    // A missing entitlement means billing has not resolved this workspace yet.
    // Failing open to unlimited there would quietly hand every trial account
    // Enterprise retention.
    assert_eq!(plan_retention_days(&[]), Some(30));
}

#[test]
fn a_workspace_can_shorten_its_own_retention() {
    let resolved = resolve(
        &class("event_log", "event", "partition_drop", Some(730)),
        Some(730),
        WorkspacePolicy {
            retain_days: Some(90),
            pin_incident_referenced: true,
        },
    );
    assert_eq!(resolved.days, Some(90));
    assert_eq!(resolved.decided_by, RetentionSource::WorkspacePolicy);
}

#[test]
fn a_workspace_cannot_buy_retention_by_asking_for_it() {
    let resolved = resolve(
        &class("event_log", "event", "partition_drop", Some(730)),
        Some(30),
        WorkspacePolicy {
            retain_days: Some(3_650),
            pin_incident_referenced: true,
        },
    );
    assert_eq!(
        resolved.days,
        Some(30),
        "a free workspace asking for ten years must still get thirty days"
    );
}

#[test]
fn a_class_the_tenant_may_not_edit_ignores_the_request_entirely() {
    let mut idempotency = class("idempotency_key", "idempotency_key", "row_delete", Some(1));
    idempotency.tenant_editable = false;
    let resolved = resolve(
        &idempotency,
        None,
        WorkspacePolicy {
            retain_days: Some(365),
            pin_incident_referenced: true,
        },
    );
    assert_eq!(
        resolved.days,
        Some(1),
        "idempotency at one day is a correctness property of the API, not a preference"
    );
}

// ── The shared-partition consequence ────────────────────────────────────────

#[test]
fn the_instance_floor_is_the_longest_entitlement_on_the_box() {
    // A partition holds March for every tenant. Dropping it because the free
    // workspace's thirty days are up would take the Scale workspace's March
    // with it. So the instance keeps the longest.
    let floor = InstanceFloor::from_effective(&[
        EffectiveRetention {
            days: Some(30),
            decided_by: RetentionSource::Plan,
        },
        EffectiveRetention {
            days: Some(365),
            decided_by: RetentionSource::Plan,
        },
        EffectiveRetention {
            days: Some(730),
            decided_by: RetentionSource::Plan,
        },
    ]);
    assert_eq!(floor.days, Some(730));
    assert_eq!(floor.workspaces, 3);
}

#[test]
fn one_unlimited_tenant_pins_a_partitioned_class_for_everybody() {
    let floor = InstanceFloor::from_effective(&[
        EffectiveRetention {
            days: Some(30),
            decided_by: RetentionSource::Plan,
        },
        EffectiveRetention {
            days: None,
            decided_by: RetentionSource::Plan,
        },
    ]);
    assert_eq!(
        floor.days, None,
        "an unlimited tenant means the partition is never dropped; that costs disk, and \
         the alternative costs somebody their data"
    );
}

#[test]
fn a_partition_count_always_rounds_up_so_live_days_are_never_dropped() {
    // 31 days of retention on a monthly scheme is two partitions, not one: the
    // month before last still holds days somebody is entitled to.
    assert_eq!(intervals_for("month", 31), 2);
    assert_eq!(intervals_for("month", 30), 1);
    assert_eq!(intervals_for("month", 400), 14);
    assert_eq!(intervals_for("day", 2), 2);
    assert_eq!(intervals_for("year", 366), 2);
}

// ── The safety property ─────────────────────────────────────────────────────

#[test]
fn retention_can_never_delete_the_suppression_list() {
    // The binding rule from the work order: an erased or expired lead must not
    // become re-contactable as a side effect. Suppression outlives the data it
    // protects, or it protects nothing.
    for table in [
        "suppression_entry",
        "instance_suppression_entry",
        "lead_tombstone",
    ] {
        assert!(
            PROTECTED_TABLES.contains(&table),
            "`{table}` must be on the retention deny-list"
        );
        assert!(
            class("anything", table, "row_delete", Some(1)).targets_protected_table(),
            "a catalogue row pointing at `{table}` must be refused"
        );
    }
}

#[test]
fn retention_can_never_delete_the_proof_of_an_erasure() {
    assert!(PROTECTED_TABLES.contains(&"erasure_certificate"));
}

#[test]
fn retention_can_never_delete_a_financial_record() {
    // design-schema.md §7.2: provider_call, credit_ledger and invoice_snapshot
    // are in the same class as a ledger entry — "retention never touches".
    for table in ["credit_ledger", "invoice_snapshot", "provider_call"] {
        assert!(
            PROTECTED_TABLES.contains(&table),
            "`{table}` is unprotected"
        );
    }
}

// ── Wiring ──────────────────────────────────────────────────────────────────

#[test]
fn the_tick_name_matches_a_seeded_scheduler_row() {
    // `0061_queue_scheduler_tick.sql` seeds `retention_prune` at objid 8 with a
    // one-hour interval. A handler registered under any other name is never
    // due, and never says so.
    assert_eq!(RetentionPruneTick.name(), TICK_NAME);
    assert_eq!(TICK_NAME, "retention_prune");
}

#[test]
fn the_job_kind_satisfies_the_column_check() {
    // `job.kind` is CHECKed against '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'.
    assert_eq!(RetentionPruneHandler.kind(), JOB_KIND);
    let (left, right) = JOB_KIND.split_once('.').expect("exactly one dot");
    assert!(!left.is_empty() && !right.is_empty() && !right.contains('.'));
}

#[test]
fn the_prune_job_gets_a_lease_long_enough_for_its_bounded_work() {
    let lease = RetentionPruneHandler
        .max_runtime()
        .expect("a bounded multi-class pass declares its own runtime");
    assert!(lease >= std::time::Duration::from_mins(5));
}

// ── Against a real database ─────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_catalogue_only_names_tables_this_schema_actually_has() {
    // The defect this guards: `0144_retention.sql` shipped two classes pointing
    // at `message_artifact`, a table no migration creates. A catalogue-driven
    // engine skips them silently, and the largest storage line in the product
    // is never pruned. `0170_data_lifecycle.sql` repoints them; this proves it.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "select c.key, c.target_table, c.time_column from retention_class c \
          where to_regclass(quote_ident(c.target_table)) is null",
    )
    .fetch_all(&pool)
    .await
    .expect("the catalogue is readable");

    assert!(
        rows.is_empty(),
        "these retention classes point at tables that do not exist, so they would \
         silently never prune: {rows:?}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_partition_drop_class_has_a_partition_registry_row() {
    // A `partition_drop` class whose parent is unregistered is a class whose
    // maintenance function never sees it — retention that reports success and
    // drops nothing.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let orphans: Vec<(String, String)> = sqlx::query_as(
        "select c.key, c.target_table from retention_class c \
          where c.method = 'partition_drop' \
            and to_regclass(quote_ident(c.target_table)) is not null \
            and not exists (select 1 from partition_registry r \
                             where r.table_name = c.target_table)",
    )
    .fetch_all(&pool)
    .await
    .expect("the catalogue is readable");

    assert!(
        orphans.is_empty(),
        "these partition_drop classes have no partition_registry row: {orphans:?}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn no_retention_class_targets_a_protected_table() {
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let protected: Vec<String> = PROTECTED_TABLES.iter().map(|t| (*t).to_owned()).collect();
    let offenders: Vec<(String, String)> = sqlx::query_as(
        "select key, target_table from retention_class where target_table = any($1::text[])",
    )
    .bind(&protected)
    .fetch_all(&pool)
    .await
    .expect("the catalogue is readable");

    assert!(
        offenders.is_empty(),
        "the catalogue points retention at tables it must never touch: {offenders:?}"
    );
}
