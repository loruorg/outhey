//! The rotation registry against the real schema.
//!
//! `tp_db::crypto::rotate::ENCRYPTED_COLUMNS` is a hand-written list of every
//! column group a key rotation must walk. A column group added to a migration
//! without a line in that list would never rotate and would silently pin the
//! instance to an old key version — the failure would surface years later, as
//! "this backup will not restore".
//!
//! So the list is checked against `information_schema`: every table exists,
//! every column exists, and every column has the type and nullability the
//! rotation code assumes. That needs a database, so every test here is
//! `#[ignore]`d and takes its DSN from [`common::require_database_url`]: a
//! plain `cargo test` counts them as ignored instead of passing without having
//! looked at a schema, and `--include-ignored` with no DSN fails rather than
//! shrugging. See `tests/common/mod.rs` for why those are the only two honest
//! shapes. The properties that need no database are in `crypto_envelope.rs`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
//
// `print_stderr` is deliberately *not* allowed. This file used to announce its
// own skip with `eprintln!`, and libtest captures the output of passing tests —
// so on every run that lacked a database the notice was swallowed and four
// unrun tests reported `ok`. The `#[ignore]` count in the summary line is the
// replacement, and it is printed uncaptured.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{PgPool, Row as _};
use tp_db::crypto::envelope::NONCE_LEN;
use tp_db::crypto::master::Keyring;
use tp_db::crypto::rotate::{ENCRYPTED_COLUMNS, ROTATION_BATCH_ROWS, TOKEN_KEY_ID_COLUMNS};

/// The SQL type Postgres says an owner expression yields, reading no rows.
///
/// An `owner_expr` entry has no column to look up in `information_schema` —
/// that is the whole point of one — so the expression itself is what has to be
/// checked, and checking the column instead is what made this file fail on
/// `webhook_secret` for its whole life.
///
/// `where false` means no row is read, but the expression is still planned
/// against the real schema, so a typo'd column, an unresolvable correlation
/// name or a wrong join raises. The `left join lateral` onto a one-row constant
/// is what guarantees a row comes back to call `pg_typeof` on even though the
/// inner query returns none; `pg_typeof` reports the expression's static type,
/// so a NULL is fine.
///
/// Verified against this schema before being relied on: the real expression
/// answers `uuid`, swapping in `w.url` answers `text`, and a nonexistent column
/// raises `column w.no_such_column does not exist`.
///
/// The interpolated fragment is `EncryptedColumn::owner_expr`, a `&'static str`
/// written in `crates/tp-db/src/crypto/rotate.rs`, and the table name is a
/// `&'static str` from the same registry. No caller input reaches the text —
/// this is the same audit `rotate::run_dynamic` states, in a test.
async fn owner_expr_type(pool: &PgPool, table: &str, expr: &str) -> String {
    let sql = format!(
        "select pg_typeof(t.owner_id)::text as owner_type \
           from (select 1) d(one) \
           left join lateral \
                (select {expr} as owner_id from {table} where false) t on true"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|error| panic!("{table}: owner expression does not type-check: {error}"));
    row.try_get("owner_type").expect("owner_type")
}

/// `(data_type, is_nullable)` for one column, or `None` when it does not exist.
async fn column_type(pool: &PgPool, table: &str, column: &str) -> Option<(String, bool)> {
    let row = sqlx::query(
        "select data_type, is_nullable \
           from information_schema.columns \
          where table_schema = 'public' and table_name = $1 and column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_optional(pool)
    .await
    .expect("information_schema is readable");
    row.map(|row| {
        let data_type: String = row.try_get("data_type").expect("data_type");
        let nullable: String = row.try_get("is_nullable").expect("is_nullable");
        (data_type, nullable == "YES")
    })
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_registered_column_exists_with_the_shape_rotation_assumes() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    for column in ENCRYPTED_COLUMNS {
        let table = column.table;

        let (id_type, id_nullable) = column_type(&pool, table, column.id_column)
            .await
            .unwrap_or_else(|| panic!("{table}.{} is missing", column.id_column));
        assert_eq!(id_type, "uuid", "{table}.{}", column.id_column);
        assert!(!id_nullable, "{table}.{} is nullable", column.id_column);

        // The owner reaches the AAD one of two ways, and checking the wrong one
        // is how this test spent its life failing on a table that rotates
        // perfectly well. `rotate_batch` does
        // `owner_expr.unwrap_or(owner_column)`, so when `owner_expr` is set the
        // column is documentation and the *expression* is what runs — and
        // `webhook_secret` deliberately has no `workspace_id` of its own,
        // because `webhook` is its tenancy boundary. Demanding the column exist
        // there asserted something rotation never reads.
        if let Some(expr) = column.owner_expr {
            let owner_type = owner_expr_type(&pool, table, expr).await;
            assert_eq!(
                owner_type, "uuid",
                "{table}: owner expression must yield a uuid, not {owner_type}"
            );
        } else {
            let (owner_type, owner_nullable) = column_type(&pool, table, column.owner_column)
                .await
                .unwrap_or_else(|| panic!("{table}.{} is missing", column.owner_column));
            assert_eq!(owner_type, "uuid", "{table}.{}", column.owner_column);
            assert_eq!(
                owner_nullable, column.owner_nullable,
                "{table}.{} nullability does not match the registry",
                column.owner_column
            );
        }

        let (ciphertext_type, _) = column_type(&pool, table, column.ciphertext_column)
            .await
            .unwrap_or_else(|| panic!("{table}.{} is missing", column.ciphertext_column));
        assert_eq!(
            ciphertext_type, "bytea",
            "{table}.{}",
            column.ciphertext_column
        );

        let (nonce_type, _) = column_type(&pool, table, column.nonce_column)
            .await
            .unwrap_or_else(|| panic!("{table}.{} is missing", column.nonce_column));
        assert_eq!(nonce_type, "bytea", "{table}.{}", column.nonce_column);

        let (key_id_type, _) = column_type(&pool, table, column.key_id_column)
            .await
            .unwrap_or_else(|| panic!("{table}.{} is missing", column.key_id_column));
        assert_eq!(key_id_type, "text", "{table}.{}", column.key_id_column);

        if let Some(alg_column) = column.alg_column {
            let (alg_type, _) = column_type(&pool, table, alg_column)
                .await
                .unwrap_or_else(|| panic!("{table}.{alg_column} is missing"));
            assert_eq!(alg_type, "text", "{table}.{alg_column}");
        }
    }

    for token in TOKEN_KEY_ID_COLUMNS {
        let (key_id_type, _) = column_type(&pool, token.table, token.key_id_column)
            .await
            .unwrap_or_else(|| panic!("{}.{} is missing", token.table, token.key_id_column));
        assert_eq!(key_id_type, "text");
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_registry_covers_every_encrypted_column_group_in_the_schema() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    // An envelope group leaves three marks in the schema — a `bytea` nonce, a
    // `bytea` ciphertext and a `text` key id — and this scans for all three
    // rather than one, because a single marker is a single point of failure for
    // the check itself. The nonce scan alone once missed `webhook_secret`
    // (bare `nonce`, no prefix, because the whole row *is* the secret), and the
    // fix at the time was to special-case that one spelling — which left the
    // check just as blind to the next group that named itself differently.
    // Three independent markers have to agree, so a group has to evade all
    // three to hide.
    //
    // Partitions are excluded: `message_event_p202608.token_key_id` is the same
    // logical column as its parent's, and reporting each month's partition as
    // an unregistered group would be noise that trains people to ignore this.
    for (marker, predicate) in [
        (
            "nonce",
            "data_type = 'bytea' and (column_name like '%\\_nonce' or column_name = 'nonce')",
        ),
        (
            "ciphertext",
            "data_type = 'bytea' \
             and (column_name like '%\\_ciphertext' or column_name = 'ciphertext')",
        ),
        (
            "key id",
            "data_type = 'text' and (column_name like '%\\_key\\_id' or column_name = 'key_id')",
        ),
    ] {
        let sql = format!(
            "select c.table_name, c.column_name \
               from information_schema.columns c \
               join pg_class pc on pc.relname = c.table_name \
               join pg_namespace pn \
                 on pn.oid = pc.relnamespace and pn.nspname = c.table_schema \
              where c.table_schema = 'public' and not pc.relispartition and {predicate} \
              order by c.table_name, c.column_name"
        );
        // The only interpolated fragment is `predicate`, a literal from the
        // array above; nothing here comes from a caller.
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&pool)
            .await
            .expect("information_schema is readable");

        // A zero here would mean the predicate matches nothing and the scan
        // proves nothing — the exact way a coverage check passes vacuously. The
        // schema has ten envelope groups, so every marker must find some.
        assert!(
            !rows.is_empty(),
            "the {marker} scan matched no columns at all, so it cannot fail"
        );

        let mut unregistered: Vec<String> = Vec::new();
        for row in rows {
            let table: String = row.try_get("table_name").expect("table_name");
            let column: String = row.try_get("column_name").expect("column_name");
            let known = ENCRYPTED_COLUMNS.iter().any(|entry| {
                entry.table == table
                    && (entry.nonce_column == column
                        || entry.ciphertext_column == column
                        || entry.key_id_column == column)
            }) || TOKEN_KEY_ID_COLUMNS
                .iter()
                .any(|entry| entry.table == table && entry.key_id_column == column);
            if !known {
                unregistered.push(format!("{table}.{column}"));
            }
        }
        assert!(
            unregistered.is_empty(),
            "these encrypted column groups would never be rotated \
             (found by the {marker} scan): {unregistered:?}"
        );
    }
}

/// `system_visible` must match what the table's RLS policy actually admits.
///
/// This is the field with no local symptom. Rotation splits the registry on it:
/// `true` is rotated once under `WorkspaceScope::system()`, `false` once per
/// workspace under `system_for`. Get it wrong in the `false` direction and the
/// rows are still reached — `tp_is_system()` is true under `system_for` too, so
/// the per-workspace pass sees them — *unless the instance has no workspaces*,
/// which is precisely when instance-level rows exist and nothing else covers
/// them. Nothing fails, nothing logs; the version simply keeps rows nobody
/// counted, and `key retire` orphans them.
///
/// So the registry claim is checked against `pg_policy` rather than believed.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn system_visible_matches_the_rls_policy_on_every_registered_table() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    let tables: Vec<(&str, bool)> = ENCRYPTED_COLUMNS
        .iter()
        .map(|column| (column.table, column.system_visible))
        .chain(
            TOKEN_KEY_ID_COLUMNS
                .iter()
                .map(|token| (token.table, token.system_visible)),
        )
        .collect();

    let mut checked = 0_usize;
    for (table, claimed) in tables {
        let row = sqlx::query(
            "select bool_or(pg_get_expr(p.polqual, p.polrelid) like '%tp_is_system%') as admits \
               from pg_policy p \
               join pg_class c on c.oid = p.polrelid \
               join pg_namespace n on n.oid = c.relnamespace and n.nspname = 'public' \
              where c.relname = $1",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .expect("pg_policy is readable");
        let admits: bool = row
            .try_get::<Option<bool>, _>("admits")
            .expect("admits")
            .unwrap_or_else(|| {
                panic!("{table} has no RLS policy with a USING clause — rotation reads this table")
            });

        assert_eq!(
            claimed,
            admits,
            "{table}: the registry says system_visible = {claimed}, but its RLS policy \
             {} name tp_is_system()",
            if admits { "does" } else { "does not" }
        );
        checked = checked.saturating_add(1);
    }

    // A loop over an empty registry would pass silently.
    assert!(checked >= ENCRYPTED_COLUMNS.len(), "the registry is empty");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_fresh_database_references_no_key_version_the_keyring_lacks() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url).await.expect("connects");

    // Whatever versions the instance actually uses, a keyring holding all of
    // them covers it, and one missing the lowest does not. Material is
    // irrelevant to a coverage check, so it is not needed to run one.
    let observed = tp_db::crypto::rotate::versions_still_in_use(&pool, &[])
        .await
        .expect("the scan runs");

    // v1 is added so the keyring is never empty on a database with nothing
    // sealed in it — but only when the scan did not already report it.
    // `Keyring::from_versions` rejects a duplicate with `v1 is listed twice`,
    // and chaining it unconditionally is why this test broke the moment the
    // registry started seeing `mailbox_oauth_authorization`: that table holds
    // rows sealed under v1, so v1 went from unobserved to observed and the
    // unconditional chain produced it twice. The test had never run against a
    // non-empty scan.
    let material = vec![0_u8; 44];
    let mut numbers: Vec<u32> = observed.iter().map(|version| version.get()).collect();
    if !numbers.contains(&1) {
        numbers.push(1);
    }
    let complete =
        Keyring::from_versions(numbers.iter().map(|number| (*number, material.as_slice())))
            .expect("a keyring with every observed version");

    let observed_ids: Vec<String> = observed.iter().map(|version| version.key_id()).collect();
    assert!(
        complete
            .check_covers(observed_ids.iter().map(String::as_str))
            .is_ok()
    );

    // The half the comment above promised and the test never asserted: a
    // keyring that drops an observed version must be *refused*. Without this
    // the test passes on a `check_covers` that returns `Ok` unconditionally,
    // which is the failure mode the boot check exists to prevent.
    //
    // Only meaningful when the scan found something. On a genuinely empty
    // database there is no version to drop, and saying so is better than
    // asserting a vacuous truth.
    if let Some(dropped) = numbers.first().copied()
        && !observed.is_empty()
    {
        let partial = Keyring::from_versions(
            numbers
                .iter()
                .filter(|number| **number != dropped)
                .map(|number| (*number, material.as_slice()))
                .chain(std::iter::once((9999_u32, material.as_slice()))),
        )
        .expect("a keyring that omits one observed version");
        assert!(
            partial
                .check_covers(observed_ids.iter().map(String::as_str))
                .is_err(),
            "a keyring missing v{dropped} must refuse to cover {observed_ids:?}"
        );
    }

    // Sanity: the constants the rotation runs on are the ones documented.
    assert_eq!(ROTATION_BATCH_ROWS, 500);
    assert_eq!(NONCE_LEN, 24);
}
