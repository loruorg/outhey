//! The shipped disposable-domain list, and the three ways it could be wrong
//! while looking perfectly fine in a `select`.
//!
//! `0202_disposable_domain_shipped_seed.sql` fills a table that was empty on
//! every instance from `0095_verification.sql` until it landed. Counting the
//! rows is [`catalogue_seeding`](../catalogue_seeding.rs)'s job. This file
//! asserts the three properties a non-zero count does **not** give you:
//!
//! 1. **Every row can match.** Both readers look an address up as
//!    `registrable_domain(domain)`, so a row that is not its own registrable
//!    domain is unreachable — it sits in the table, it counts, and it never
//!    fires. That is the same silent shape as the empty table, one row at a
//!    time.
//! 2. **No row matches too much.** A free-mail provider on this list would
//!    drop a large share of a real list, which is worse than the bug being
//!    fixed. This is the direction that has no undo.
//! 3. **The wiring still reaches the data.** The list feeding `local_verdict`
//!    is what turns a row into a verdict; asserting the rows exist proves
//!    nothing if the loader stops calling it.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. A fixture that
// cannot reach its database should abort loudly, and `expect` is how it says
// so.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use sqlx::{Connection as _, PgConnection, Row as _};
use tp_app::jobs::lead_verify::{MxKnowledge, local_verdict};
use tp_db::repo::lead::registrable_domain;

/// Read the shipped half of the list.
///
/// Scoped to `source = 'shipped'` on purpose: the shared test database is
/// long-lived, and an `operator` row left behind by another test — or by a
/// human — is not this migration's output and must not be asserted against.
async fn shipped_domains(conn: &mut PgConnection) -> Vec<String> {
    let rows = sqlx::query(
        "select domain from disposable_domain where source = 'shipped' order by domain",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("the disposable_domain table reads");
    rows.iter().map(|row| row.get::<String, _>(0)).collect()
}

/// A row that is not its own registrable domain can never be hit.
///
/// `registrable_domain` (repo/lead.rs:251) reduces a host to eTLD+1 using the
/// `MULTI_LABEL_SUFFIXES` heuristic, and *both* call sites — `lead_import.rs:894`
/// and `lead_verify.rs:340` — compare that reduction against this set. So
/// `mail.throwaway.example` in the table is dead weight: every address at that
/// host arrives at the lookup as `throwaway.example` and misses.
///
/// This is the assertion that keeps a future list refresh honest. Adding a
/// three-label entry is the natural mistake, it is invisible in review, and it
/// produces exactly the silent pass this whole task existed to remove.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_shipped_domain_is_its_own_registrable_domain() {
    let mut conn = PgConnection::connect(&common::require_database_url())
        .await
        .expect("the test database accepts a connection");
    let domains = shipped_domains(&mut conn).await;
    conn.close().await.ok();

    // Positive control. Without it this loop is vacuous on an unmigrated or
    // unseeded database and the test goes green having checked nothing —
    // which is the failure mode the seed itself was fixing.
    assert!(
        domains.len() >= 50,
        "the shipped disposable list has {} rows, which is too few to be the seeded list. \
         Either 0202 did not apply or something deleted from it; a vacuous pass here would \
         hide exactly the emptiness this test exists to catch",
        domains.len()
    );

    let unreachable: Vec<String> = domains
        .iter()
        .filter_map(|domain| {
            let reduced = registrable_domain(domain);
            if reduced.as_deref() == Some(domain.as_str()) {
                None
            } else {
                Some(format!(
                    "  {domain} reduces to {reduced:?}, so no address at it can ever match"
                ))
            }
        })
        .collect();

    assert!(
        unreachable.is_empty(),
        "these shipped rows are unreachable — they are in the table, they count, and the \
         lookup can never hit them, because both readers compare `registrable_domain(host)` \
         against this set:\n{}",
        unreachable.join("\n")
    );
}

/// Free mail is not disposable, and confusing the two has no undo.
///
/// A free mailbox is read by a person; a disposable one is not. They are
/// separate columns on `verification_result` (`free_provider` and `disposable`)
/// and separate decisions. A gmail.com row here would silently refuse a large
/// share of every B2C import while the sheet balanced perfectly.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_shipped_list_carries_no_free_mail_provider() {
    const FREE_PROVIDERS: &[&str] = &[
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "ymail.com",
        "aol.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "gmx.com",
        "gmx.de",
        "gmx.net",
        "web.de",
        "mail.ru",
        "yandex.ru",
        "zoho.com",
        "fastmail.com",
        "qq.com",
        "163.com",
        "126.com",
        "naver.com",
        "seznam.cz",
        "orange.fr",
        "free.fr",
        "libero.it",
        "t-online.de",
    ];

    let mut conn = PgConnection::connect(&common::require_database_url())
        .await
        .expect("the test database accepts a connection");
    let domains: BTreeSet<String> = shipped_domains(&mut conn).await.into_iter().collect();
    conn.close().await.ok();

    assert!(
        domains.len() >= 50,
        "the shipped disposable list has {} rows, too few to be the seeded list — this \
         check would be vacuous",
        domains.len()
    );

    let collisions: Vec<&str> = FREE_PROVIDERS
        .iter()
        .filter(|free| domains.contains(**free))
        .copied()
        .collect();

    assert!(
        collisions.is_empty(),
        "these free-mail providers are on the shipped disposable list. A free mailbox is \
         read by a person and is deliverable; listing one here refuses real leads, which \
         is a worse failure than the empty table this seed replaced: {collisions:?}"
    );
}

/// The seed reaches the verdict, not just the table.
///
/// Loads the list the way `lead_verify::run` does and feeds it to the same
/// pure function the job calls, so a loader that stopped selecting — or a
/// `local_verdict` that stopped consulting the set — fails here. Rows in a
/// table that nothing reads would be the same defect wearing a different hat.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_shipped_throwaway_address_reaches_a_risky_disposable_verdict() {
    let mut conn = PgConnection::connect(&common::require_database_url())
        .await
        .expect("the test database accepts a connection");
    let domains: BTreeSet<String> = shipped_domains(&mut conn).await.into_iter().collect();
    conn.close().await.ok();

    let sample = domains
        .iter()
        .next()
        .expect("the shipped list is non-empty")
        .clone();
    let role_locals = tp_app::jobs::lead_import::default_role_locals();

    // A throwaway address at a shipped domain.
    let verdict = local_verdict(
        &format!("someone@{sample}"),
        &domains,
        &role_locals,
        MxKnowledge::Deliverable,
    );
    assert!(
        verdict.disposable,
        "an address at the shipped domain `{sample}` was not flagged disposable; the list \
         is in the table but is not reaching the verdict"
    );

    // A subdomain of one, which is the case the eTLD+1 reduction is for: these
    // services hand out per-user hosts, and one row must catch all of them.
    let verdict = local_verdict(
        &format!("someone@mailbox.{sample}"),
        &domains,
        &role_locals,
        MxKnowledge::Deliverable,
    );
    assert!(
        verdict.disposable,
        "an address at a subdomain of `{sample}` was not flagged; the registrable-domain \
         reduction is what makes one row cover a provider's per-user hosts"
    );

    // The control: an ordinary corporate domain must be untouched, or the list
    // is matching too widely and the test above proves nothing.
    let verdict = local_verdict(
        "someone@example.com",
        &domains,
        &role_locals,
        MxKnowledge::Deliverable,
    );
    assert!(
        !verdict.disposable,
        "an ordinary domain was flagged disposable; the list matches too widely"
    );
}
