//! Make `sqlx::migrate!` notice a **new** migration file.
//!
//! [`crate::migrate::MIGRATOR`] is built by `sqlx::migrate!("../../migrations")`,
//! which expands to an `include_str!` per file it finds. `include_str!` gives
//! cargo a rerun trigger for each file that existed *at expansion time*, so
//! editing `0121_classification.sql` correctly rebuilds — but **adding**
//! `0192_lead_label_tier.sql` does not. Nothing tells cargo the directory
//! listing is an input, so the crate is considered fresh and the stale
//! `MIGRATOR` — missing the newest migration entirely — is linked into every
//! dependent test binary.
//!
//! That is a silent failure, and it weakens every embedded-migration test in
//! the tree rather than one: `tenancy.rs`'s RLS-policy coverage,
//! `migrate.rs::versions_are_unique_and_ascending` (which cannot catch a
//! duplicate version in a file it cannot see), and
//! `tests/classification_tier_guard.rs`'s column scan all iterate `MIGRATOR`.
//! CI can green against a migration set that is missing the newest file — which
//! is exactly the file under review.
//!
//! Observed directly: the tier-guard scan passed against a stale `MIGRATOR`
//! until a `tp-db` rebuild was forced by hand.
//!
//! Watching the directory rather than the files closes it: a create, a rename
//! and a delete all change the directory's mtime, so any of them invalidates
//! the crate and the macro re-expands over the real contents.

fn main() {
    // Relative to this crate's root (`backend/crates/tp-db`), so this is
    // `backend/migrations` — the same path `sqlx::migrate!` is given.
    println!("cargo:rerun-if-changed=../../migrations");
}
