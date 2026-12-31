//! The chain hash must cover **which credential acted**.
//!
//! # Why this is a security test and not bookkeeping
//!
//! `Principal::user_id()` records an API key's *minter*, not the actor. For any
//! key-driven action `actor_id` names the human who created the key — possibly
//! years earlier, possibly someone who has since left — and
//! `api_key_public_id` is the only column that says which credential was
//! actually used.
//!
//! Until migration 0198 that column was outside `tp_audit_entry_hash` and
//! outside the immutable tuple in `tp_audit_log_guard`. Measured against a real
//! database on the pre-0198 schema, with the guard fully active and only the
//! GDPR erasure flag set:
//!
//! ```text
//! set local app.erasure = 'on';
//! update audit_log_entry_p202608 set api_key_public_id = 'tp_pk_forged'
//!  where seq = 20;                                              -- UPDATE 1
//! select count(*) from tp_audit_chain_defects(null::uuid, 0, 1000);  -- 0
//! ```
//!
//! An attacker whose key A was revoked could move A's actions onto key B and
//! every tamper check still passed. These tests are what makes that come back
//! red.
//!
//! # What each test pins, and what break it catches
//!
//! 1. [`the_hash_changes_when_only_the_credential_changes`] — the hash function
//!    itself reads the column. Catches: dropping `api_key_public_id` from
//!    `tp_audit_entry_hash_v2`, or `coalesce`-ing it to a constant.
//! 2. [`a_written_entry_is_sealed_under_definition_two`] — the *writer* uses the
//!    definition that covers it, so test 1 applies to real rows. Catches: a
//!    later `create or replace function tp_audit_log_append()` that reverts to
//!    the 14-argument hash, which is exactly how 0197's `set lock_timeout`
//!    clause could be lost too.
//! 3. [`the_erasure_path_cannot_rewrite_the_credential`] — the guard refuses it
//!    on the only application-reachable UPDATE path. Catches: dropping
//!    `api_key_public_id` or `hash_version` from the guard's immutable tuple.
//!    This is the half that protects rows written *before* 0198, whose hashes
//!    are definition 1 and cannot be re-sealed.
//! 4. [`a_real_redaction_is_still_allowed_and_leaves_the_chain_intact`] — the
//!    regression guard on 3. Catches: tightening the guard into something that
//!    also blocks Article 17 erasure, which would trade a forensics hole for a
//!    compliance one.
//!
//! Everything here needs a live database and is `#[ignore]`d, matching the rest
//! of the suite: a plain `cargo test` reports these as ignored rather than
//! passing without having run.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. Tests may `expect`,
// index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{Connection as _, PgConnection, Row as _};
use uuid::Uuid;

/// One writer at a time on the instance chain.
///
/// Three of the tests below append to the instance chain, whose head is one row
/// taken `for update`, and `tp_audit_log_append()` gives itself a two-second
/// lock budget (0197). Run in parallel these would queue on each other for no
/// reason, and a `55P03` timeout would read as the product being broken rather
/// than as the suite competing with itself. A tokio `Mutex` because the guard
/// is held across `.await`, and because it does not poison — one failing test
/// still leaves the next able to report its own verdict.
static INSTANCE_CHAIN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The 15 arguments of `tp_audit_entry_hash_v2`, with everything but the
/// credential pinned, so a difference in the output can only come from the
/// credential.
const HASH_V2: &str = "select tp_audit_entry_hash_v2( \
        decode(repeat('ab', 32), 'hex'), \
        '11111111-1111-1111-1111-111111111111'::uuid, \
        '22222222-2222-2222-2222-222222222222'::uuid, \
        timestamptz '2026-08-09 12:00:00Z', \
        7::bigint, \
        'api_key', \
        '33333333-3333-3333-3333-333333333333'::uuid, \
        $1, \
        'lead.deleted', 'lead', '44444444-4444-4444-4444-444444444444'::uuid, \
        'ok', null, 'req-1', null) as digest";

async fn connect(url: &str) -> PgConnection {
    PgConnection::connect(url)
        .await
        .expect("the test database accepts a connection")
}

async fn hash_with_credential(conn: &mut PgConnection, credential: Option<&str>) -> Vec<u8> {
    sqlx::query(HASH_V2)
        .bind(credential)
        .fetch_one(conn)
        .await
        .expect("tp_audit_entry_hash_v2 exists and runs")
        .try_get::<Vec<u8>, _>("digest")
        .expect("digest")
}

/// Changing only `api_key_public_id` must change the digest.
///
/// The break this catches: `api_key_public_id` silently absent from the
/// definition-2 preimage, which is the pre-0198 state and produces equal
/// digests here.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_hash_changes_when_only_the_credential_changes() {
    let url = common::require_database_url();
    let mut conn = connect(&url).await;

    let alpha = hash_with_credential(&mut conn, Some("tp_pk_alpha")).await;
    let beta = hash_with_credential(&mut conn, Some("tp_pk_beta")).await;
    let absent = hash_with_credential(&mut conn, None).await;

    assert_eq!(alpha.len(), 32, "sha256 is 32 bytes");
    assert_ne!(
        alpha, beta,
        "two entries differing only in which API key acted hash the same, so \
         moving an action from a revoked key onto another is undetectable"
    );
    assert_ne!(
        alpha, absent,
        "an entry with a credential hashes the same as one without, so the \
         credential can be erased from the record undetected"
    );

    // Determinism, so the inequalities above mean what they say rather than
    // reflecting a nonce or a clock read inside the digest.
    let alpha_again = hash_with_credential(&mut conn, Some("tp_pk_alpha")).await;
    assert_eq!(
        alpha, alpha_again,
        "the hash is not deterministic, so no verifier can ever recompute it"
    );
}

/// An entry written by the real trigger is sealed under definition 2, and its
/// stored hash is what definition 2 produces for it.
///
/// The break this catches: `tp_audit_log_append()` recreated against the
/// 14-argument hash, or writing `hash_version = 1`. Either would leave new rows
/// with the credential outside their hash while every other test still passed.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_written_entry_is_sealed_under_definition_two() {
    let url = common::require_database_url();
    let _serialised = INSTANCE_CHAIN.lock().await;
    let mut conn = connect(&url).await;

    let id = Uuid::now_v7();
    let credential = format!("tp_pk_{}", Uuid::now_v7().simple());

    // Rolled back: this test asserts about the writer, not about leaving a row
    // behind. The instance chain's `next_seq` advances either way, which is
    // fine — the chain tolerates its head moving, it is `seq` gaps *within
    // written rows* that are a defect.
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query(
        "insert into audit_log_entry \
             (id, workspace_id, actor_kind, actor_id, api_key_public_id, action, result) \
         values ($1, null, 'api_key', $2, $3, 'lead.deleted', 'ok')",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(&credential)
    .execute(&mut *tx)
    .await
    .expect("the audit insert lands");

    let row = sqlx::query(
        "select hash_version, api_key_public_id, \
                hash = tp_audit_entry_hash_v2( \
                    prev_hash, id, workspace_id, occurred_at, seq, actor_kind, actor_id, \
                    api_key_public_id, action, target_kind, target_id, result, reason, \
                    request_id, payload_sha256) as seals_under_v2, \
                hash = tp_audit_entry_hash( \
                    prev_hash, id, workspace_id, occurred_at, seq, actor_kind, actor_id, \
                    action, target_kind, target_id, result, reason, request_id, \
                    payload_sha256) as seals_under_v1 \
           from audit_log_entry where id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .expect("the row we just inserted is readable");

    let version: i16 = row.try_get("hash_version").expect("hash_version");
    let stored_credential: Option<String> =
        row.try_get("api_key_public_id").expect("api_key_public_id");
    let under_v2: bool = row.try_get("seals_under_v2").expect("seals_under_v2");
    let under_v1: bool = row.try_get("seals_under_v1").expect("seals_under_v1");

    // Prove the row under test is the one we wrote, so the assertions below are
    // not about somebody else's row or about no row at all.
    assert_eq!(stored_credential.as_deref(), Some(credential.as_str()));
    assert_eq!(
        version, 2,
        "the append trigger must seal under definition 2"
    );
    assert!(
        under_v2,
        "the stored hash is not what definition 2 produces for this row, so the \
         writer and the verifier disagree"
    );
    assert!(
        !under_v1,
        "the stored hash also matches definition 1, so the two definitions are \
         not actually distinguishable and a downgrade of hash_version would go \
         unnoticed"
    );

    tx.rollback().await.expect("rollback");
}

/// The GDPR erasure path may not rewrite the credential.
///
/// This is the half that covers rows written before 0198: their hashes are
/// definition 1 and can never cover the credential, but the guard refuses the
/// UPDATE whenever the row was written.
///
/// The break this catches: `api_key_public_id` (or `hash_version`) dropped from
/// the immutable tuple in `tp_audit_log_guard`, which is the pre-0198 state and
/// makes this UPDATE succeed.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_erasure_path_cannot_rewrite_the_credential() {
    let url = common::require_database_url();
    let _serialised = INSTANCE_CHAIN.lock().await;
    let mut conn = connect(&url).await;

    let id = Uuid::now_v7();
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query(
        "insert into audit_log_entry \
             (id, workspace_id, actor_kind, actor_id, api_key_public_id, action, result) \
         values ($1, null, 'api_key', $2, 'tp_pk_original', 'lead.deleted', 'ok')",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .execute(&mut *tx)
    .await
    .expect("the audit insert lands");

    // The erasure flag is the *only* thing that makes `audit_log_entry`
    // writable at all, so this is the strongest position an attacker reaches
    // without superuser — and it is a position the application itself occupies
    // during a lawful erasure.
    sqlx::query("set local app.erasure = 'on'")
        .execute(&mut *tx)
        .await
        .expect("the erasure flag is settable");

    let refused = sqlx::query("update audit_log_entry set api_key_public_id = $2 where id = $1")
        .bind(id)
        .bind("tp_pk_forged")
        .execute(&mut *tx)
        .await;

    let error = refused.expect_err(
        "rewriting api_key_public_id under the erasure flag was ACCEPTED — the \
         only record of which credential acted is editable by the erasure path",
    );
    let message = error.to_string();
    assert!(
        message.contains("audit redaction may only clear"),
        "refused, but not by the append-only guard: {message}"
    );

    // A transaction that raised is aborted; nothing to roll forward.
    tx.rollback().await.expect("rollback");
}

/// A lawful Article 17 redaction still works and still leaves the chain intact.
///
/// The break this catches: over-tightening `tp_audit_log_guard` so it rejects
/// the six columns an erasure is *supposed* to clear — which would turn a
/// forensics fix into a compliance failure, and is the obvious wrong way to
/// make the test above pass.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_real_redaction_is_still_allowed_and_leaves_the_chain_intact() {
    let url = common::require_database_url();
    let _serialised = INSTANCE_CHAIN.lock().await;
    let mut conn = connect(&url).await;

    let id = Uuid::now_v7();
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query(
        "insert into audit_log_entry \
             (id, workspace_id, actor_kind, actor_id, api_key_public_id, action, result, \
              actor_label, target_label, ip, user_agent) \
         values ($1, null, 'api_key', $2, 'tp_pk_original', 'lead.deleted', 'ok', \
                 'Amy Example', 'amy@example.com', '203.0.113.7'::inet, 'curl/8')",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .execute(&mut *tx)
    .await
    .expect("the audit insert lands");

    let seq: i64 = sqlx::query("select seq from audit_log_entry where id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("the row is readable")
        .try_get("seq")
        .expect("seq");

    sqlx::query("set local app.erasure = 'on'")
        .execute(&mut *tx)
        .await
        .expect("the erasure flag is settable");

    let cleared = sqlx::query(
        "update audit_log_entry \
            set actor_label = null, target_label = null, ip = null, user_agent = null, \
                before_state = null, after_state = null \
          where id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("a lawful Article 17 redaction must still be permitted")
    .rows_affected();

    // An UPDATE that matched nothing would make every assertion below vacuous.
    assert_eq!(cleared, 1, "the redaction matched no row");

    let row = sqlx::query(
        "select actor_label, redacted_at is not null as marked from audit_log_entry \
          where id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .expect("the redacted row is readable");
    assert!(
        row.try_get::<Option<String>, _>("actor_label")
            .expect("actor_label")
            .is_none(),
        "the redaction did not actually clear actor_label"
    );
    assert!(
        row.try_get::<bool, _>("marked").expect("marked"),
        "a redaction must stamp redacted_at"
    );

    // And the chain the redaction was designed not to disturb is undisturbed.
    let defects =
        sqlx::query("select count(*) as defects from tp_audit_chain_defects(null::uuid, $1, 10)")
            .bind(seq)
            .fetch_one(&mut *tx)
            .await
            .expect("the verifier runs")
            .try_get::<i64, _>("defects")
            .expect("defects");
    assert_eq!(
        defects, 0,
        "a lawful redaction broke the hash chain, which is the one thing the \
         six-column carve-out exists to prevent"
    );

    tx.rollback().await.expect("rollback");
}
