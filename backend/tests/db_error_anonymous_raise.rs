//! A PL/pgSQL `raise … using errcode` arrives with **no constraint name**, and
//! the operator must still learn which function raised it — without the client
//! learning anything new at all.
//!
//! A table `CHECK` always names its constraint, so `DbError::Check { constraint }`
//! was self-describing for every violation the schema declares. A
//! `raise exception … using errcode = '23514'` has no constraint to name, so
//! `db.constraint()` is `None` and `error.rs` renders the literal `"unknown"`.
//! Every trigger-raised violation in this tree therefore reached the operator as
//! `Db(Check { constraint: "unknown" })` — a sentence with the subject removed.
//!
//! The obvious repair is to hang `db.message()` (or `detail()`) on the variant.
//! That leaks. A check violation's `DETAIL` reads `Failing row contains (…)`,
//! a `raise` message is whatever the trigger author interpolated, and this
//! codebase suppresses 5xx detail on purpose (`error.rs::to_problem_json` — the
//! lone `501` exception had to be argued for). So the fix logs at the mapping
//! site and leaves the variant's shape alone: there is no new value on the type,
//! therefore no `{:?}` or `.to_string()` anywhere downstream can render one.
//!
//! This file is the control for that claim, and it has to prove **both halves**
//! at once — a fix that improves the log while quietly widening the response is
//! worse than the `"unknown"` it replaces:
//!
//! 1. the operator output names the raising function, and
//! 2. the HTTP body is byte-identical to the one today's code produces.
//!
//! ## Why the assertions are shaped the way they are
//!
//! Rule: *a test that cannot fail proves nothing*. Two guards against that here.
//!
//! * A **positive control** fires a violation of a real, *named* table `CHECK`
//!   through the identical code path. It must come back named. If the anonymous
//!   assertion below ever passes because the fixture silently stopped reaching
//!   the database, this one goes red first.
//! * The byte-identical assertion is built from
//!   `DbError::Check { constraint: "unknown" }` constructed **by hand** — the
//!   exact value the pre-fix mapper produced — and compared against the document
//!   rendered from a *real* raise. Both are rendered inside one request scope, so
//!   `request_id` and `instance` are the same on both sides and the comparison is
//!   about the payload rather than about the clock.
//!
//! ## The thing the issue got wrong
//!
//! `routine()` does **not** name the PL/pgSQL function. Measured against the
//! Postgres 17 this suite runs on:
//!
//! ```text
//! ERROR:  23514: synthetic probe 42
//! CONTEXT:  PL/pgSQL function inline_code_block line 1 at RAISE
//! LOCATION:  exec_stmt_raise, pl_exec.c:3897
//! ```
//!
//! `routine()` is the `R` field — always `exec_stmt_raise` for a `raise`,
//! because that is the C function in `pl_exec.c` reporting it. The name the
//! operator needs is in the `W` (context) field, the procedural-language call
//! stack, which sqlx exposes as `PgDatabaseError::where()`. The assertion below
//! pins that distinction so nobody "simplifies" the log line back to `routine`.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;
use tp_api::ApiError;
use tp_api::context::{RequestContext, scope};
use tp_db::DbError;
use tp_domain::ids::RequestId;

mod common;

// ── capturing what the operator would see ───────────────────────────────────

/// A `MakeWriter` that keeps the formatted log lines in memory.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("the capture lock is not poisoned"))
            .into_owned()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the capture lock is not poisoned")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Convert the error the way shipping code does, with a subscriber attached, and
/// hand back both the classified error and everything tracing saw.
fn classify_capturing_logs(error: sqlx::Error) -> (DbError, String) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    // `DbError::from` is the mapping site and is where the log is emitted.
    let classified = tracing::subscriber::with_default(subscriber, || DbError::from(error));
    (classified, capture.text())
}

// ── the test ────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[allow(
    clippy::too_many_lines,
    reason = "the two halves — the operator sees the function, the client sees \
              nothing new — have to be measured against one and the same error \
              object from one and the same raise. Splitting them into separate \
              tests would let one half pass against an error the other half \
              never saw, which is exactly the confusion this file exists to end."
)]
async fn an_anonymous_raise_names_its_function_to_the_operator_and_nothing_to_the_client() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let owner = common::register_owner(&ctx, "anonraise").await;
    let pool = ctx.pool();
    let workspace = owner.workspace_id.as_uuid();

    // ── fixture ─────────────────────────────────────────────────────────────
    // `classification_tier_guard` (0121_classification.sql:80) refuses a
    // classification whose `stage` is neither `human` nor `rule` when the label
    // it sets is tier 2. `lead_label.tier` is GENERATED ALWAYS from
    // `system_key` (0192), so asking for `won` is how a tier-2 label is made.
    let thread = uuid::Uuid::now_v7();
    sqlx::query("insert into thread (id, workspace_id, muted) values ($1, $2, false)")
        .bind(thread)
        .bind(workspace)
        .execute(pool)
        .await
        .expect("the thread fixture inserts as the owner");

    let label = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into lead_label (id, workspace_id, name, polarity, is_system, system_key) \
         values ($1, $2, 'Won', 'positive', true, 'won')",
    )
    .bind(label)
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the tier-2 label fixture inserts as the owner");

    let tier: i16 = sqlx::query_scalar("select tier from lead_label where id = $1")
        .bind(label)
        .fetch_one(pool)
        .await
        .expect("the label reads back");
    assert_eq!(
        tier, 2,
        "the fixture must actually be tier 2, or the guard never fires and \
         every assertion below is vacuous"
    );

    // A tier-1 label, for the positive control below. `tier` is derived from
    // `system_key`, so a label with no system key is tier 1.
    let plain_label = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into lead_label (id, workspace_id, name, polarity, is_system) \
         values ($1, $2, 'Interested', 'positive', false)",
    )
    .bind(plain_label)
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the tier-1 label fixture inserts as the owner");

    // ── positive control: a NAMED violation still reports its name ──────────
    // `classification_band_shape` is a real table CHECK:
    //   CHECK (stage <> 'model' OR confidence IS NOT NULL AND band IS NOT NULL)
    //
    // The label is deliberately **tier 1**: `classification_tier_guard` is a
    // BEFORE ROW trigger and therefore runs before any table CHECK is
    // evaluated, so a tier-2 label here would raise anonymously and this
    // control would silently become a second copy of the subject. Everything
    // else on the row is valid, so exactly one constraint can fire.
    let named_error = sqlx::query(
        "insert into classification \
             (id, workspace_id, thread_id, outcome, stage, label_id) \
         values ($1, $2, $3, 'labelled', 'model', $4)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(thread)
    .bind(plain_label)
    .execute(pool)
    .await
    .expect_err("a `model` stage with no confidence violates classification_band_shape");

    let (named, named_logs) = classify_capturing_logs(named_error);
    match &named {
        DbError::Check { constraint } => assert_eq!(
            constraint, "classification_band_shape",
            "a table CHECK names its constraint; if this is `unknown` the \
             fixture is not reaching the constraint it thinks it is"
        ),
        other => panic!("expected a Check from a table CHECK violation, got {other:?}"),
    }
    assert!(
        named_logs.is_empty(),
        "a *named* violation is self-describing and must not be logged here — \
         23505 in particular is routine control flow on the send path and \
         logging it would be noise. Captured:\n{named_logs}"
    );

    // ── the subject: an anonymous PL/pgSQL raise ────────────────────────────
    let raised = sqlx::query(
        "insert into classification \
             (id, workspace_id, thread_id, outcome, stage, label_id, confidence, band) \
         values ($1, $2, $3, 'labelled', 'model', $4, 0.9, 'high')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(thread)
    .bind(label)
    .execute(pool)
    .await
    .expect_err("a `model` stage may not set a tier-2 label");

    // Pin the wire facts before classification, so a sqlx change that starts
    // populating `constraint` for raises is a red test rather than a silent
    // behaviour swap.
    let db = raised
        .as_database_error()
        .expect("a raise arrives as a database error");
    assert_eq!(db.code().as_deref(), Some("23514"));
    assert_eq!(
        db.constraint(),
        None,
        "the premise of this whole issue: a PL/pgSQL raise has no constraint to name"
    );
    let pg = db
        .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
        .expect("the test database is Postgres");
    assert_eq!(
        pg.routine(),
        Some("exec_stmt_raise"),
        "`routine()` is the C source routine, NOT the PL/pgSQL function — this \
         is why the log line reports `where()` instead. If this ever changes, \
         revisit the comment in tp-db/src/error.rs."
    );
    assert!(
        pg.r#where()
            .is_some_and(|context| context.contains("classification_tier_guard")),
        "the `W` (context) field is the only place the raising function is \
         named; got {:?}",
        pg.r#where()
    );

    let (classified, logs) = classify_capturing_logs(raised);

    // ── half one: the operator learns which function raised it ──────────────
    match &classified {
        DbError::Check { constraint } => assert_eq!(
            constraint, "unknown",
            "the variant is deliberately unchanged; the detail belongs in the log"
        ),
        other => panic!("expected Check for 23514, got {other:?}"),
    }
    assert!(
        logs.contains(r#"context="PL/pgSQL function classification_tier_guard()"#),
        "the operator output must name the function that raised, and it must \
         come from the `context` field — `logs.contains(\"…tier_guard\")` alone \
         would also pass on the raise text, which is not the same claim. \
         Captured:\n{logs}"
    );
    assert!(
        logs.contains(r#"sqlstate="23514""#),
        "the operator output must carry the SQLSTATE. Captured:\n{logs}"
    );
    assert!(
        logs.contains("db_message=") || logs.contains("may not set tier-2 label"),
        "the operator output must carry the raise message. Captured:\n{logs}"
    );
    // Honest about what is *not* there: Postgres does not set the `t` (table)
    // field for an anonymous raise, so there is no `table=` in this line. The
    // function name in `context` is what localises it, and asserting a
    // `table=` here would be asserting a field that can never appear.
    assert!(
        !logs.contains("table="),
        "if Postgres has started populating `table` for raises, the comment in \
         tp-db/src/error.rs and this control both need revisiting. Captured:\n{logs}"
    );

    // ── half two: the client body did not move by one byte ──────────────────
    // Rendered in a single request scope so `request_id` and `instance` match
    // on both sides; the only thing that can differ is the payload.
    let (from_raise, baseline) = scope(
        RequestContext::new(RequestId::new(), "POST", "/api/v1/threads/0190f2a1"),
        async {
            let from_raise = ApiError::from(classified);
            let baseline = ApiError::from(DbError::Check {
                // Byte-for-byte what the pre-fix mapper produced.
                constraint: "unknown".to_owned(),
            });
            (
                (from_raise.status(), from_raise.to_problem_json()),
                (baseline.status(), baseline.to_problem_json()),
            )
        },
    )
    .await;

    assert_eq!(
        from_raise, baseline,
        "the response for a trigger-raised violation must be exactly what it \
         was before the log line existed"
    );

    let body = serde_json::to_string(&from_raise.1).expect("the problem document serialises");
    assert!(
        !body.contains("classification_tier_guard"),
        "the raising function must never reach the client: {body}"
    );
    assert!(
        !body.contains("tier-2") && !body.contains("may not set"),
        "the raise message must never reach the client: {body}"
    );
    assert!(
        !body.contains(&thread.to_string()) && !body.contains(&label.to_string()),
        "no row value may reach the client: {body}"
    );
    assert!(
        !body.contains("detail"),
        "a 5xx carries no detail at all (error.rs::to_problem_json): {body}"
    );

    // ── half three: the bytes axum actually writes ──────────────────────────
    //
    // Everything above stops at `to_problem_json()`. That *is* the only body
    // source `IntoResponse` has today — it computes `let body =
    // self.to_problem_json();` and serialises that — but "the document is the
    // body" is a structural claim about a function that somebody may later wrap
    // or decorate, and the whole point of this file is that a leak here would
    // be worse than the defect it fixes. So this drives a **fresh** real raise
    // all the way to the response bytes and diffs those instead of trusting the
    // structure.
    let raised_again = sqlx::query(
        "insert into classification \
             (id, workspace_id, thread_id, outcome, stage, label_id, confidence, band) \
         values ($1, $2, $3, 'labelled', 'model', $4, 0.9, 'high')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(thread)
    .bind(label)
    .execute(pool)
    .await
    .expect_err("a `model` stage may not set a tier-2 label");
    let (classified_again, _) = classify_capturing_logs(raised_again);

    let (wire, wire_baseline) = scope(
        RequestContext::new(RequestId::new(), "POST", "/api/v1/threads/0190f2a1"),
        async {
            let raised = ApiError::from(classified_again).into_response();
            let control = ApiError::from(DbError::Check {
                constraint: "unknown".to_owned(),
            })
            .into_response();
            let (raised_status, control_status) = (raised.status(), control.status());
            let raised_body = axum::body::to_bytes(raised.into_body(), 1 << 20)
                .await
                .expect("the problem body is finite");
            let control_body = axum::body::to_bytes(control.into_body(), 1 << 20)
                .await
                .expect("the problem body is finite");
            ((raised_status, raised_body), (control_status, control_body))
        },
    )
    .await;

    assert_eq!(
        wire, wire_baseline,
        "the bytes axum writes for a trigger-raised violation must be exactly \
         the bytes it wrote before the log line existed"
    );

    let on_the_wire = String::from_utf8(wire.1.to_vec()).expect("the problem body is UTF-8");
    for leaked in [
        "classification_tier_guard",
        "may not set",
        "tier-2",
        "exec_stmt_raise",
        "PL/pgSQL",
        "23514",
        "unknown",
    ] {
        assert!(
            !on_the_wire.contains(leaked),
            "`{leaked}` reached the HTTP response body: {on_the_wire}"
        );
    }
}
