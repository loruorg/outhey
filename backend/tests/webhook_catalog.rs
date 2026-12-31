//! The event catalogue in Rust and the event catalogue in the schema are one
//! catalogue.
//!
//! `webhook_event_type` is a real table with a real foreign key: `event.type`
//! references it, and `repo::event::append` refuses to write an event whose
//! kind the catalogue does not know. So a name that exists in
//! `tp_app::services::webhook::EVENT_CATALOG` but not in
//! `migrations/0153_webhook_event_catalog.sql` is an event the product claims to
//! emit and physically cannot store — which is exactly the class of gap this
//! file exists to catch, and exactly what the empty catalogue was before WP-12.
//!
//! The comparison is textual, against the migration file, so it runs without a
//! database. A second test, gated on `OUTHEY_TEST_DATABASE_URL`, checks the
//! same thing against a live schema.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    // A database-gated test says on stderr why it skipped. A test that skips
    // silently is a test everybody believes ran.
)]

mod common;

use std::collections::BTreeSet;

use tp_app::services::webhook::{EVENT_CATALOG, is_builtin_event};

/// The seed migrations, embedded so this test needs no filesystem layout.
///
/// There are two. `0153` seeds the built-in catalogue; `0170` adds the three
/// data-lifecycle kinds, because `event.type` is a foreign key and the erasure
/// it ships would otherwise write nothing to the event log at all. Both are
/// scanned, or a name seeded by one of them looks orphaned against the other.
const SEED_SQL: &[&str] = &[
    include_str!("../migrations/0153_webhook_event_catalog.sql"),
    include_str!("../migrations/0170_data_lifecycle.sql"),
];

/// Every `('name', …)` inserted into `webhook_event_type`.
///
/// Scoped to that statement rather than the whole file: `0170` also inserts
/// into other tables, and counting those rows as event types would invent
/// orphans that do not exist.
fn seeded_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for sql in SEED_SQL {
        let mut in_statement = false;
        for line in sql.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("insert into webhook_event_type") {
                in_statement = true;
                continue;
            }
            if !in_statement {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("('")
                && let Some(end) = rest.find('\'')
            {
                names.insert(rest[..end].to_owned());
            }
            // A statement ends at its terminating semicolon; anything after it
            // belongs to a different table.
            if trimmed.ends_with(';') {
                in_statement = false;
            }
        }
    }
    names
}

/// Every name the application knows.
fn declared_names() -> BTreeSet<String> {
    EVENT_CATALOG
        .iter()
        .map(|entry| entry.name.to_owned())
        .collect()
}

#[test]
fn the_migration_seeds_exactly_the_names_the_application_declares() {
    let seeded = seeded_names();
    let declared = declared_names();

    let missing: Vec<&String> = declared.difference(&seeded).collect();
    assert!(
        missing.is_empty(),
        "these event types are declared in Rust but never seeded, so `event.type`'s \
         foreign key will reject them and the event will be silently dropped: {missing:?}"
    );

    let orphaned: Vec<&String> = seeded.difference(&declared).collect();
    assert!(
        orphaned.is_empty(),
        "these rows are seeded but the application never emits them, so a workspace \
         can subscribe to an event that will never fire: {orphaned:?}"
    );
}

#[test]
fn the_catalogue_is_not_empty() {
    // The regression guard for the actual defect: `webhook_event_type` shipped
    // as an empty table, which made every `event::append` a no-op.
    assert!(
        EVENT_CATALOG.len() >= 50,
        "the published catalogue in design-api.md §5.2 has more than fifty kinds"
    );
    assert!(!seeded_names().is_empty());
}

#[test]
fn every_name_the_product_promises_is_present() {
    // The parity events, by name. A consumer switching from the parity target
    // branches on these exact strings.
    for required in [
        "email_sent",
        "email_opened",
        "link_clicked",
        "reply_received",
        "auto_reply_received",
        "email_bounced",
        "lead_unsubscribed",
        "lead_interested",
        "lead_not_interested",
        "lead_meeting_booked",
        "lead_out_of_office",
        "lead_wrong_person",
        "campaign_completed",
        "campaign_completed_for_lead_without_reply",
        "account_error",
    ] {
        assert!(
            is_builtin_event(required),
            "`{required}` is a parity event; dropping it breaks an existing consumer"
        );
        assert!(seeded_names().contains(required));
    }
}

#[test]
fn names_match_the_schemas_regex_and_categories_match_its_check_constraint() {
    // `0150_webhook_event_type.sql`: `name ~ '^[a-z][a-z0-9_]*$'` and a
    // ten-value category CHECK. Both fail at migration time, which is far later
    // than here.
    const CATEGORIES: &[&str] = &[
        "sending",
        "lead_status",
        "campaign",
        "lead_lifecycle",
        "mailbox",
        "deliverability",
        "crm",
        "agent",
        "system",
        "billing",
    ];
    for entry in EVENT_CATALOG {
        let mut chars = entry.name.chars();
        let first = chars.next().expect("a non-empty name");
        assert!(
            first.is_ascii_lowercase(),
            "`{}` must start with a lowercase letter",
            entry.name
        );
        assert!(
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "`{}` does not match the schema's name regex",
            entry.name
        );
        assert!(
            CATEGORIES.contains(&entry.category),
            "`{}` has category `{}`, which the CHECK constraint refuses",
            entry.name,
            entry.category
        );
    }
}

#[test]
fn every_kind_points_at_a_documented_payload_schema() {
    // `GET /webhooks/event_types` returns these refs so a consumer can generate
    // types. A ref that is not a `$ref` is a broken promise in the response.
    for entry in EVENT_CATALOG {
        assert!(
            entry
                .payload_schema_ref
                .starts_with("#/components/schemas/"),
            "`{}` has payload_schema_ref `{}`, which is not an OpenAPI $ref",
            entry.name,
            entry.payload_schema_ref
        );
        assert!(!entry.description.trim().is_empty());
        assert!(
            entry.description.ends_with('.'),
            "`{}`'s description is shown next to a checkbox and should read as a \
             sentence",
            entry.name
        );
    }
}

#[test]
fn the_lead_status_events_cover_every_system_label() {
    // design-api.md §5.2: one event per system label, plus custom labels under
    // `lead_<slug>`. A missing one means a label change that fires nothing.
    let statuses: Vec<&str> = EVENT_CATALOG
        .iter()
        .filter(|entry| entry.category == "lead_status")
        .map(|entry| entry.name)
        .collect();
    for label in [
        "lead_interested",
        "lead_not_interested",
        "lead_neutral",
        "lead_meeting_booked",
        "lead_meeting_completed",
        "lead_closed",
        "lead_lost",
        "lead_out_of_office",
        "lead_wrong_person",
    ] {
        assert!(statuses.contains(&label), "`{label}` is missing");
    }
}

#[test]
fn a_disabled_endpoint_announces_itself_through_the_catalogue() {
    // "Disabling is never silent" (design-api.md §5.5) only holds if there is
    // an event to carry the news.
    assert!(is_builtin_event("webhook_disabled"));
}

/// The same check against a live schema, for a build that has one.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_live_schema_holds_every_declared_event_type() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");

    // outhey:cross-tenant-ok the built-in catalogue rows carry no workspace.
    let rows: Vec<(String,)> =
        sqlx::query_as("select name from webhook_event_type where workspace_id is null")
            .fetch_all(&pool)
            .await
            .expect("the catalogue is readable");
    let live: BTreeSet<String> = rows.into_iter().map(|(name,)| name).collect();

    let declared = declared_names();
    let missing: Vec<&String> = declared.difference(&live).collect();
    assert!(
        missing.is_empty(),
        "the migrations have run but these kinds are absent, so appending one of \
         them would violate event.type's foreign key: {missing:?}"
    );
}
