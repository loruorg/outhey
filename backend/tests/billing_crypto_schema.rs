//! The crypto invoice reader and the migrations that back it, kept in step.
//!
//! `query!` is banned in this workspace, so nothing compile-checks
//! `INVOICE_COLUMNS` against `invoice_snapshot`. A column dropped from the
//! constant is a field that silently stops being read; a column renamed in a
//! migration is a `select` that fails at runtime, on the billing page, in
//! production. This file is the gate that catches both without a database:
//! it reads the migrations as text and the constant as a constant.
//!
//! It also gates two claims the code makes that a reader would otherwise have
//! to take on trust:
//!
//! * the `crypto_settlement` check constraint and [`Settlement`] agree on the
//!   settlement vocabulary — if they drift, every write of the new word fails
//!   the constraint at runtime;
//! * `invoice_snapshot` has a system-scope read arm. Without it
//!   `local_invoice` returns `None` for every webhook and no invoice ever
//!   settles. That failure is silent — the delivery is recorded `ignored` —
//!   which is exactly why it is asserted here rather than left to a live test.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::services::billing_crypto::{INVOICE_COLUMNS, Settlement};

/// The table `invoice_snapshot` was created by.
const STRIPE_SQL: &str = include_str!("../migrations/0163_stripe.sql");
/// The migration that widened it with the crypto facts.
const CRYPTO_SQL: &str = include_str!("../migrations/0185_crypto_invoicing.sql");
/// The migration that let the system scope find an invoice by processor id.
const SYSTEM_READ_SQL: &str = include_str!("../migrations/0191_invoice_snapshot_system_read.sql");

/// Every settlement word the Rust side can produce.
const EVERY_SETTLEMENT: [Settlement; 7] = [
    Settlement::Unpaid,
    Settlement::Pending,
    Settlement::Settled,
    Settlement::Underpaid,
    Settlement::Overpaid,
    Settlement::Expired,
    Settlement::Invalid,
];

/// The column each entry of `INVOICE_COLUMNS` actually reads.
///
/// `stripe_invoice_id as invoice_id` reads `stripe_invoice_id`; the alias is
/// what `FromRow` binds to and is checked separately.
fn selected_columns() -> Vec<String> {
    INVOICE_COLUMNS
        .split(',')
        .map(|entry| {
            let entry = entry.split_whitespace().collect::<Vec<_>>().join(" ");
            match entry.split_once(" as ") {
                Some((column, _alias)) => column.trim().to_owned(),
                None => entry.trim().to_owned(),
            }
        })
        .filter(|column| !column.is_empty())
        .collect()
}

/// The DDL of a migration, with every `--` comment line dropped.
///
/// These migrations carry long prose rationales, and an assertion that a word
/// is absent has to mean absent *from the schema* rather than absent from the
/// paragraph explaining why it is absent.
fn ddl(sql: &str) -> String {
    sql.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("--") && !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Is `column` defined by either migration?
fn defined(column: &str) -> bool {
    // `0163` declares them in a `create table` body, `0185` with `add column`.
    STRIPE_SQL
        .lines()
        .map(str::trim)
        .any(|line| line.starts_with(&format!("{column} ")))
        || CRYPTO_SQL
            .lines()
            .map(str::trim)
            .any(|line| line.starts_with(&format!("add column {column} ")))
}

#[test]
fn every_column_the_reader_selects_exists_in_a_migration() {
    let columns = selected_columns();
    assert_eq!(
        columns.len(),
        26,
        "the projection changed shape; InvoiceRow has 26 fields"
    );
    for column in &columns {
        assert!(
            defined(column),
            "`{column}` is selected by INVOICE_COLUMNS but no migration defines it"
        );
    }
}

#[test]
fn every_crypto_column_the_migration_adds_is_read_back() {
    // The other direction. A migration that adds a fact nothing reads is a
    // fact that does not exist as far as the product is concerned — and for
    // crypto billing the whole point is that the quote, the arrival and the
    // settlement are all *stored and readable*, not merely written.
    let columns = selected_columns();
    for line in CRYPTO_SQL.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("add column ") else {
            continue;
        };
        let column = rest.split_whitespace().next().unwrap_or_default();
        assert!(
            columns.iter().any(|selected| selected == column),
            "0185 adds `{column}` but INVOICE_COLUMNS never reads it back"
        );
    }
}

#[test]
fn the_reader_aliases_the_primary_key_so_the_row_is_processor_agnostic() {
    // The column is still named `stripe_invoice_id`; the struct field is not,
    // because the id belongs to whichever processor issued the invoice.
    assert!(
        INVOICE_COLUMNS.contains("stripe_invoice_id as invoice_id"),
        "the alias is what keeps InvoiceRow from lying about who issued the id"
    );
}

#[test]
fn the_settlement_vocabulary_matches_the_check_constraint() {
    // Extract the quoted words from the `crypto_settlement in (...)` list.
    let (_, tail) = CRYPTO_SQL
        .split_once("crypto_settlement in")
        .expect("0185 constrains crypto_settlement");
    let (list, _) = tail.split_once(')').expect("the constraint list closes");
    let allowed: Vec<&str> = list
        .split('\'')
        .skip(1)
        .step_by(2)
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .collect();

    for settlement in EVERY_SETTLEMENT {
        assert!(
            allowed.contains(&settlement.as_str()),
            "`{}` is a Settlement the code can write but the check constraint rejects it",
            settlement.as_str()
        );
    }
    for word in &allowed {
        assert!(
            Settlement::parse(word).is_some(),
            "the constraint admits `{word}` but Settlement cannot parse it"
        );
    }
    assert_eq!(
        allowed.len(),
        EVERY_SETTLEMENT.len(),
        "the two vocabularies must be the same size, not merely overlapping"
    );
}

#[test]
fn the_settlement_words_are_distinct_from_the_shared_status_words() {
    // `crypto_settlement` and `status` are deliberately separate columns: one
    // is the crypto-side truth, the other is what any client renders. If a
    // settlement word were ever also a status word the two would be confusable
    // in a query written from memory.
    for settlement in EVERY_SETTLEMENT {
        let status = settlement.invoice_status();
        assert!(
            matches!(status, "paid" | "open" | "void"),
            "`{}` maps to `{status}`, which is not an invoice status",
            settlement.as_str()
        );
        assert_eq!(
            settlement.is_paid(),
            status == "paid",
            "`{}` disagrees with itself about whether it is paid",
            settlement.as_str()
        );
    }
}

#[test]
fn the_system_scope_can_read_an_invoice_or_no_webhook_ever_settles() {
    let ddl = ddl(SYSTEM_READ_SQL);
    assert!(
        ddl.contains("create policy invoice_snapshot_system_read on invoice_snapshot"),
        "without this policy `local_invoice` returns None for every delivery"
    );
    assert!(
        ddl.contains("for select"),
        "the system arm must be read-only; nothing needs instance-wide invoice writes"
    );
    assert!(
        !ddl.contains("for all"),
        "a `for all` arm would let a system connection rewrite any invoice in the instance"
    );
    assert!(
        ddl.contains("using (tp_is_system())"),
        "the arm must be keyed on tp_is_system(), which no request principal can set"
    );
}

#[test]
fn the_payment_table_is_keyed_so_a_redelivered_webhook_cannot_double_count() {
    // The idempotency boundary the handler relies on. If this key were ever
    // relaxed, `on conflict (invoice_id, payment_ref) do update` stops being
    // an upsert and the same coins are recorded twice.
    assert!(
        CRYPTO_SQL.contains("primary key (invoice_id, payment_ref)"),
        "crypto_payment must be keyed on the processor's per-arrival reference"
    );
    assert!(
        CRYPTO_SQL.contains("delivery_id        text        primary key"),
        "crypto_webhook_event's delivery id is the exactly-once boundary"
    );
}

#[test]
fn money_columns_are_numeric_and_never_floating_point() {
    // The one thing that cannot be walked back. A `double precision` here
    // would silently reprice invoices, and no amount of `Decimal` in Rust
    // would save it.
    for column in ["crypto_amount_due", "crypto_rate", "crypto_amount_received"] {
        let line = CRYPTO_SQL
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(&format!("add column {column} ")))
            .unwrap_or_else(|| panic!("0185 must define `{column}`"));
        assert!(
            line.contains("numeric("),
            "`{column}` is money and must be `numeric`, not `{line}`"
        );
    }
    let ddl = ddl(CRYPTO_SQL);
    for floating in ["double precision", "float8", " real ", " float "] {
        assert!(
            !ddl.contains(floating),
            "`{floating}` appears in the schema; no floating-point column belongs here"
        );
    }
}
