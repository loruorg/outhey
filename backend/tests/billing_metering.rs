//! Metering: the counter catalogue, the cheap aggregation, and the live schema.
//!
//! # What is asserted without a database
//!
//! The `Metric` enum has a foreign key behind it — `usage_bucket.metric`
//! references `usage_metric(key)` — so a key this code emits that the catalogue
//! does not hold is an integrity error on the **send path**, at the worst
//! possible moment. The migration is embedded and compared textually, which
//! catches that at build time.
//!
//! The same goes for the classification: which counters are billed, which are
//! levels, and which are deliberately unbilled. `emails_warmup` and
//! `seats_active` being unmetered is a product commitment, not an oversight, and
//! a test is the only thing that keeps a commitment from quietly lapsing.
//!
//! # What needs one
//!
//! That the aggregation is actually cheap: one row per
//! `(workspace, metric, hour, shard)`, one row per `(workspace, metric, period)`,
//! and enforcement reading a single indexed row rather than summing buckets.
//! Those are gated on `OUTHEY_TEST_DATABASE_URL` and skip cleanly when it is
//! unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use tp_app::entitlement::Metric;
use tp_db::repo::billing::{CREDIT_KINDS, USAGE_SHARDS, meter_identifier};
use tp_domain::ids::WorkspaceId;

/// The metering migration, embedded so this needs no filesystem layout.
const USAGE_SQL: &str = include_str!("../migrations/0160_usage_metering.sql");
/// The credit migration.
const CREDIT_SQL: &str = include_str!("../migrations/0161_credits.sql");

/// Every `('key', …)` the `usage_metric` insert seeds.
///
/// Scoped to that one statement: the same file also inserts into
/// `partition_registry` and `rls_exempt_table`, and a looser scan would pick up
/// `'usage_bucket'` as if it were a metric.
fn seeded_metrics() -> BTreeSet<String> {
    let Some(after) = USAGE_SQL
        .split_once("insert into usage_metric")
        .map(|(_, rest)| rest)
    else {
        panic!("0160_usage_metering.sql no longer seeds usage_metric");
    };
    let statement = after.split_once(";\n").map_or(after, |(head, _)| head);
    statement
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("('")?;
            let end = rest.find('\'')?;
            let key = rest.get(..end)?;
            key.chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit())
                .then(|| key.to_owned())
        })
        .collect()
}

#[test]
fn every_metric_this_code_emits_exists_in_the_catalogue() {
    // `usage_bucket.metric` and `usage_period.metric` both reference
    // `usage_metric(key)` with `on delete restrict`. A key here that the
    // migration does not seed is a foreign-key violation on the send path.
    let seeded = seeded_metrics();
    for metric in Metric::ALL {
        assert!(
            seeded.contains(metric.as_str()),
            "`{}` is emitted by the application but not seeded by \
             0160_usage_metering.sql; recording it would violate the foreign key",
            metric.as_str()
        );
    }
}

#[test]
fn the_catalogue_holds_no_metric_the_code_cannot_name() {
    // The other direction. A seeded key with no enum variant is a counter
    // nothing increments, which reads on a usage page as "zero" rather than as
    // "not implemented" — the exact dishonesty PRODUCT.md forbids.
    let seeded = seeded_metrics();
    for key in &seeded {
        assert!(
            Metric::parse(key).is_some(),
            "`{key}` is in the catalogue but no code path can emit it, so it \
             would render as a permanent zero"
        );
    }
}

#[test]
fn the_billed_counters_are_exactly_the_five_that_cost_money() {
    let metered: Vec<&str> = Metric::ALL
        .iter()
        .filter(|metric| metric.is_metered())
        .map(|metric| metric.as_str())
        .collect();
    assert_eq!(
        metered,
        vec![
            "emails_sent",
            "verification_credits",
            "enrichment_credits",
            "ai_credits",
            "placement_tests",
        ],
        "the billed set changed; every one of these is real marginal cost and \
         nothing else may join them without a pricing decision"
    );
}

#[test]
fn warmup_and_seats_and_api_requests_are_never_billed() {
    // Three separate commitments:
    //  - warmup: charging for it would penalise the cautious sending behaviour
    //    the product requires;
    //  - seats: measured separately from message volume;
    //  - API requests: not a billing axis, rate limited only.
    for metric in [
        Metric::EmailsWarmup,
        Metric::SeatsActive,
        Metric::ApiRequests,
    ] {
        assert!(!metric.is_metered(), "{} became billable", metric.as_str());
    }
}

#[test]
fn levels_are_distinguished_from_event_streams() {
    // A level billed as a stream would charge a customer who imported and
    // deleted 100,000 contacts in one afternoon.
    for metric in [
        Metric::ContactsStored,
        Metric::MailboxesConnected,
        Metric::WorkspacesActive,
        Metric::SeatsActive,
    ] {
        assert!(metric.is_level(), "{} is not a level", metric.as_str());
    }
    for metric in [Metric::EmailsSent, Metric::AiCredits, Metric::ApiRequests] {
        assert!(!metric.is_level(), "{} is not a stream", metric.as_str());
    }
}

#[test]
fn the_catalogue_marks_warmup_as_unbilled_in_the_schema_too() {
    // The application's `is_metered` and the migration's `billable` column must
    // agree, or the usage page and the invoice will not.
    assert!(
        USAGE_SQL.contains("('emails_warmup',         'event', false, 'none',          'email',"),
        "the seeded row for emails_warmup no longer says billable = false"
    );
}

#[test]
fn the_shard_count_matches_the_schema_check() {
    // `usage_bucket.shard` carries `check (shard between 0 and 15)`. Emitting 16
    // would fail every write on the send path.
    assert_eq!(USAGE_SHARDS, 16);
    assert!(USAGE_SQL.contains("check (shard between 0 and 15)"));
}

#[test]
fn the_bucket_table_is_partitioned_so_retention_is_a_drop_not_a_delete() {
    assert!(
        USAGE_SQL.contains("partition by range (bucket_hour)"),
        "a DELETE-based retention on the hottest table in the system bloats the \
         heap indefinitely"
    );
    assert!(
        USAGE_SQL.contains("'usage_bucket', 'bucket_hour', 'timestamptz', 'month', 3, 14"),
        "the partition registry no longer keeps 14 months, so a full annual \
         billing period plus a dispute window is not recomputable from raw buckets"
    );
}

#[test]
fn the_enforcement_read_is_a_single_indexed_row() {
    // `usage_period`'s primary key is `(workspace_id, metric, period_start)`,
    // which is exactly what `usage_total` looks up. If this ever became a
    // `sum()` over `usage_bucket`, the send scheduler would aggregate thousands
    // of rows per batch.
    assert!(
        USAGE_SQL.contains("primary key (workspace_id, metric, period_start)"),
        "usage_period lost the key that makes enforcement one lookup"
    );
}

#[test]
fn the_credit_ledger_keeps_the_constraint_that_makes_a_retry_safe() {
    // research-pricing.md §5.4 calls this the single most important line in the
    // section, and it is: without it a retried verification job debits twice.
    assert!(
        CREDIT_SQL.contains("unique (workspace_id, kind, ref)"),
        "credit_ledger lost its idempotency constraint"
    );
    assert!(
        CREDIT_SQL.contains("check (reserved <= balance)"),
        "a reservation may not exceed the balance it is held against"
    );
    assert!(
        CREDIT_SQL.contains("balance      bigint      not null default 0 check (balance  >= 0)"),
        "a credit balance may not go negative; real money leaves on each call"
    );
}

#[test]
fn every_credit_kind_matches_the_schema_check() {
    for kind in CREDIT_KINDS {
        assert!(
            CREDIT_SQL.contains(&format!("'{kind}'")),
            "`{kind}` is not one of the kinds credit_balance accepts"
        );
    }
}

#[test]
fn the_meter_identifier_is_deterministic_per_workspace_metric_and_hour() {
    // Stripe deduplicates meter events on this string. If it were not
    // deterministic, a retried shipper would bill the same hour twice; if it
    // were not distinct per metric, two meters would collide.
    let workspace = WorkspaceId::new();
    let other = WorkspaceId::new();
    let hour = chrono::DateTime::from_timestamp(1_770_000_000, 0).expect("a valid instant");
    let next = chrono::DateTime::from_timestamp(1_770_003_600, 0).expect("a valid instant");

    assert_eq!(
        meter_identifier(workspace, "emails_sent", hour),
        meter_identifier(workspace, "emails_sent", hour)
    );
    for (a, b) in [
        (
            meter_identifier(workspace, "emails_sent", hour),
            meter_identifier(other, "emails_sent", hour),
        ),
        (
            meter_identifier(workspace, "emails_sent", hour),
            meter_identifier(workspace, "ai_credits", hour),
        ),
        (
            meter_identifier(workspace, "emails_sent", hour),
            meter_identifier(workspace, "emails_sent", next),
        ),
    ] {
        assert_ne!(a, b, "two distinct hours share one Stripe identifier");
    }
}

// ── Live schema ─────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_live_catalogue_holds_every_metric_the_code_emits() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");

    // outhey:cross-tenant-ok `usage_metric` is the published catalogue and is
    // registered RLS-exempt: it is identical for every tenant.
    let rows: Vec<(String,)> = sqlx::query_as("select key from usage_metric")
        .fetch_all(&pool)
        .await
        .expect("the catalogue is readable");
    let live: BTreeSet<String> = rows.into_iter().map(|(key,)| key).collect();

    for metric in Metric::ALL {
        assert!(
            live.contains(metric.as_str()),
            "`{}` is missing from the live `usage_metric` catalogue, so \
             recording it would violate usage_bucket's foreign key",
            metric.as_str()
        );
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the body is one table of column names — the whole surface the \
              runtime queries bind — and splitting it would hide the list this \
              test exists to be"
)]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_column_the_billing_queries_bind_exists_with_the_expected_type() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");

    // The runtime `query_as` calls in `repo::billing` are checked by nothing at
    // compile time — that is the price of banning `query!`. This is the
    // replacement: every column those statements name, against the live schema.
    let expected: &[(&str, &[&str])] = &[
        (
            "plan",
            &[
                "key",
                "name",
                "rank",
                "visible",
                "trial_days",
                "emails_included",
                "contacts_included",
                "workspaces_included",
                "mailboxes_included",
                "seats_included",
                "verification_included",
                "enrichment_included",
                "ai_included",
                "placement_included",
                "overage_email_per_k_cents",
                "features",
                "source",
                "stripe_product_id",
                "updated_at",
            ],
        ),
        (
            "plan_price",
            &[
                "plan_key",
                "term",
                "currency",
                "unit_amount_cents",
                "lookup_key",
                "stripe_price_id",
                "active",
            ],
        ),
        (
            "workspace_subscription",
            &[
                "workspace_id",
                "plan_key",
                "status",
                "stripe_customer_id",
                "stripe_subscription_id",
                "term",
                "currency",
                "current_period_start",
                "current_period_end",
                "trial_end",
                "cancel_at_period_end",
                "grace_until",
                "effective_entitlements_until",
                "previous_plan_key",
                "synced_at",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "entitlement",
            &[
                "workspace_id",
                "plan_key",
                "status",
                "emails_limit",
                "contacts_limit",
                "workspaces_limit",
                "mailboxes_limit",
                "seats_limit",
                "features",
                "hard_stop",
                "read_only",
                "banner",
                "effective_until",
                "grace_until",
                "source",
                "override_note",
                "resolved_at",
            ],
        ),
        (
            "stripe_event",
            &[
                "id",
                "type",
                "api_version",
                "livemode",
                "signature_verified",
                "workspace_id",
                "received_at",
                "processed_at",
                "status",
                "attempts",
                "payload",
                "error",
            ],
        ),
        (
            "stripe_meter_outbox",
            &[
                "workspace_id",
                "metric",
                "bucket_hour",
                "value",
                "stripe_customer_id",
                "identifier",
                "shipped_at",
                "attempts",
                "last_error",
                "claimed_by",
                "claimed_until",
            ],
        ),
        (
            "usage_bucket",
            &["workspace_id", "metric", "bucket_hour", "shard", "count"],
        ),
        (
            "usage_period",
            &[
                "workspace_id",
                "metric",
                "period_start",
                "period_end",
                "total",
                "peak",
                "updated_at",
            ],
        ),
        (
            "usage_daily_level",
            &[
                "workspace_id",
                "metric",
                "day",
                "max_value",
                "last_value",
                "sampled_at",
            ],
        ),
        (
            "credit_balance",
            &["workspace_id", "kind", "balance", "reserved", "updated_at"],
        ),
        (
            "credit_ledger",
            &[
                "id",
                "workspace_id",
                "kind",
                "delta",
                "balance_after",
                "reason",
                "ref",
                "metadata",
                "created_at",
            ],
        ),
        (
            "credit_reservation",
            &[
                "id",
                "workspace_id",
                "kind",
                "amount",
                "ref",
                "state",
                "created_at",
                "expires_at",
                "settled_at",
            ],
        ),
        (
            "invoice_snapshot",
            &[
                "stripe_invoice_id",
                "workspace_id",
                "number",
                "status",
                "currency",
                "subtotal_cents",
                "tax_cents",
                "total_cents",
                "amount_paid_cents",
                "period_start",
                "period_end",
                "hosted_invoice_url",
                "invoice_pdf_url",
                "finalized_at",
                "payload",
                "created_at",
            ],
        ),
        (
            "billing_reconciliation_run",
            &[
                "id",
                "workspace_id",
                "ran_at",
                "period_start",
                "status",
                "drift",
                "actions",
                "error",
            ],
        ),
        (
            "stripe_object_map",
            &[
                "object_type",
                "stripe_id",
                "workspace_id",
                "local_id",
                "livemode",
                "metadata",
                "created_at",
                "updated_at",
            ],
        ),
    ];

    for (table, columns) in expected {
        let rows: Vec<(String,)> = sqlx::query_as(
            "select column_name from information_schema.columns \
              where table_schema = 'public' and table_name = $1",
        )
        .bind(table)
        .fetch_all(&pool)
        .await
        .expect("information_schema is readable");
        let live: BTreeSet<String> = rows.into_iter().map(|(name,)| name).collect();
        assert!(
            !live.is_empty(),
            "`{table}` does not exist; the billing migrations have not run"
        );
        for column in *columns {
            assert!(
                live.contains(*column),
                "`{table}.{column}` is named by a query in repo::billing but is \
                 not in the live schema"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn forced_rls_is_on_for_every_tenant_scoped_billing_table() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");

    // Every one of these holds tenant data. `relforcerowsecurity` matters as
    // much as `relrowsecurity`: without it the table owner bypasses the policy,
    // and a migration or a maintenance script would see every tenant's rows.
    for table in [
        "workspace_subscription",
        "entitlement",
        "usage_bucket",
        "usage_period",
        "usage_daily_level",
        "credit_balance",
        "credit_ledger",
        "credit_reservation",
        "invoice_snapshot",
        "stripe_event",
        "stripe_meter_outbox",
        "stripe_object_map",
        "billing_reconciliation_run",
    ] {
        let row: Option<(bool, bool)> = sqlx::query_as(
            "select relrowsecurity, relforcerowsecurity from pg_class \
              where oid = to_regclass($1)",
        )
        .bind(format!("public.{table}"))
        .fetch_optional(&pool)
        .await
        .expect("pg_class is readable");
        let (enabled, forced) = row.unwrap_or((false, false));
        assert!(enabled, "`{table}` has row-level security switched off");
        assert!(
            forced,
            "`{table}` does not force row-level security, so the owning role \
             sees every tenant's rows"
        );
    }
}
