//! The rollup, the alert evaluator, and the HTTP edge in front of them.
//!
//! Most of this runs with **no database in reach** — the pool is
//! `tp_db::connect_lazy` pointed at a port nothing listens on (SPEC.md §6) — so
//! everything asserted here is a property of the code rather than of a fixture.
//! The tests that genuinely need Postgres are at the bottom, gated on
//! `OUTHEY_TEST_DATABASE_URL`, and skip loudly rather than fail when it is
//! unset: a suite that goes red for a missing dependency teaches people to
//! ignore red suites.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_app::jobs::alert_evaluate::{
    ACTIVE_WINDOW_HOURS, ProtectionEvaluateTick, QUARANTINE_HOURS, RuleOutcome,
};
use tp_app::jobs::analytics_rollup::{
    AnalyticsBackfillJob, AnalyticsRollupTick, BATCH_SIZE, MAX_BACKFILL_DAYS,
    MAX_BATCHES_PER_WORKSPACE, SweepReport, current_as_of, lag_is_stale,
};
use tp_app::jobs::registry::{JobHandler, JobRegistry};
use tp_app::scheduler::{TickHandler, TickRegistry};
use tp_db::repo::analytics as repo;

// ── the HTTP edge ───────────────────────────────────────────────────────────

async fn call(path: &str) -> (StatusCode, serde_json::Value) {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("a valid request");
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("the body reads");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn every_analytics_endpoint_refuses_an_unauthenticated_caller_before_touching_the_database() {
    // The pool points at a port nothing listens on, so a 401 here also proves
    // the refusal costs no query and cannot be bypassed by a database that is
    // slow, empty or lying.
    for path in [
        "/api/v1/analytics/overview",
        "/api/v1/analytics/daily",
        "/api/v1/analytics/movers?metric=reply_rate",
        "/api/v1/analytics/incidents",
        "/api/v1/reports/definitions",
        "/api/v1/reports/deliverability",
        "/api/v1/reports/schedule",
    ] {
        let (status, body) = call(path).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} answered {status}");
        assert_eq!(body["code"], "unauthenticated", "{path}");
    }
}

#[tokio::test]
async fn the_analytics_and_report_surfaces_are_documented_in_the_openapi_contract() {
    let (status, document) = call("/api/v1/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");

    for path in [
        "/analytics/overview",
        "/analytics/daily",
        "/analytics/movers",
        "/analytics/campaigns/{campaign_id}",
        "/analytics/mailboxes/{mailbox_id}",
        "/analytics/mailboxes/{mailbox_id}/health",
        "/analytics/messages/{scheduled_send_id}",
        "/analytics/attempts/{attempt_id}/transcript",
        "/analytics/incidents",
        "/analytics/incidents/{incident_id}",
        "/reports/definitions",
        "/reports/deliverability",
        "/reports/schedule",
    ] {
        assert!(paths.contains_key(path), "{path} is not in the contract");
    }
}

#[tokio::test]
async fn a_range_that_cannot_be_served_is_refused_with_a_problem_document() {
    // Unauthenticated, so this asserts the *shape* of the refusal rather than
    // the range check itself — the range check has its own unit tests, and an
    // endpoint that validated a range before authenticating would be leaking
    // that the endpoint exists.
    let (status, body) = call("/api/v1/analytics/overview?from=2020-01-01&to=2026-01-01").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body["type"].is_string(), "RFC 9457 problem+json");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn scheduled_report_creates_one_private_notification()
-> Result<(), Box<dyn std::error::Error>> {
    use tp_db::repo::report_schedule;
    use tp_domain::ids::UserId;

    let ctx = common::ctx_with_database(common::require_database_url());
    let owner = common::register_owner(&ctx, "report").await;
    let workspace = owner.workspace_id;
    let user = owner.user.id;
    let mut tx = tp_db::WorkspaceScope::system_for(workspace)
        .begin(ctx.pool())
        .await?;
    let now = ctx.now();
    let next = now + chrono::Duration::days(1);
    report_schedule::save(&mut tx, workspace, user, "weekly", false, next).await?;
    report_schedule::save(&mut tx, workspace, user, "daily", true, now).await?;
    let id = sqlx::query_scalar::<_, uuid::Uuid>(
        "select id from scheduled_report where workspace_id = $1 and created_by = $2",
    )
    .bind(workspace)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(
        report_schedule::claim(&mut tx, workspace, id, now)
            .await?
            .as_deref(),
        Some("daily")
    );
    let subject = "Activity report";
    assert!(report_schedule::deliver(&mut tx, workspace, id, now, next, subject).await?);
    assert!(!report_schedule::deliver(&mut tx, workspace, id, now, next, subject).await?);
    assert_eq!(
        report_schedule::history(&mut tx, workspace, user).await?,
        [subject]
    );
    assert!(
        report_schedule::history(&mut tx, workspace, UserId::new())
            .await?
            .is_empty()
    );
    assert!(
        report_schedule::claim(&mut tx, workspace, id, now)
            .await?
            .is_none()
    );
    tx.rollback().await?;
    Ok(())
}

// ── the tick contracts ──────────────────────────────────────────────────────

#[test]
fn the_rollup_tick_registers_alongside_the_queues_own_maintenance() {
    let registry = TickRegistry::with_queue_maintenance()
        .with(std::sync::Arc::new(AnalyticsRollupTick::default()))
        .expect("the rollup tick registers")
        .with(std::sync::Arc::new(ProtectionEvaluateTick))
        .expect("the protection tick registers");

    let names = registry.names();
    assert!(names.contains(&"analytics_rollup"));
    assert!(names.contains(&"protection_evaluate"));
}

#[test]
fn registering_the_rollup_tick_twice_is_refused_rather_than_silently_replaced() {
    let registry = TickRegistry::new()
        .with(std::sync::Arc::new(AnalyticsRollupTick::default()))
        .expect("first registration");
    let duplicate = registry.with(std::sync::Arc::new(AnalyticsRollupTick::default()));
    assert!(
        duplicate.is_err(),
        "two rollups for one workspace would double-count every additive measure"
    );
}

#[test]
fn the_tick_names_match_rows_the_schema_actually_seeds() {
    // `0061_queue_scheduler_tick.sql` is the source of truth. A handler whose
    // name has no row never runs, and the failure mode is silence.
    let seeded = include_str!("../migrations/0061_queue_scheduler_tick.sql");
    for name in [
        AnalyticsRollupTick::default().name(),
        ProtectionEvaluateTick.name(),
    ] {
        assert!(
            seeded.contains(&format!("('{name}'")),
            "{name} is not seeded in scheduler_tick"
        );
    }
}

#[test]
fn the_backfill_job_registers_and_its_kind_matches_the_schemas_pattern() {
    let registry = JobRegistry::new()
        .with(std::sync::Arc::new(AnalyticsBackfillJob))
        .expect("the backfill job registers");
    assert!(registry.get("analytics.backfill").is_some());

    let kind = AnalyticsBackfillJob.kind();
    assert!(kind.len() <= 64);
    let (left, right) = kind.split_once('.').expect("kind is namespaced");
    assert!(left.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
    assert!(right.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
}

#[test]
fn one_workspace_cannot_monopolise_a_thirty_second_tick() {
    let ceiling =
        BATCH_SIZE.saturating_mul(i64::try_from(MAX_BATCHES_PER_WORKSPACE).unwrap_or(i64::MAX));
    assert!(
        ceiling <= 100_000,
        "a single workspace may consume up to {ceiling} events per tick"
    );
    const { assert!(MAX_BACKFILL_DAYS <= 400) };
}

#[test]
fn staleness_and_as_of_are_computed_rather_than_asserted() {
    assert!(!lag_is_stale(299, 300));
    assert!(lag_is_stale(301, 300));

    let now = chrono::Utc::now();
    assert!(current_as_of(now, 120) < now);
    assert_eq!(current_as_of(now, 0), now);
    assert_eq!(current_as_of(now, -30), now, "never report the future");
}

#[test]
fn a_sweep_report_is_serialisable_onto_the_tick_row() {
    let json = serde_json::to_value(SweepReport {
        workspaces: 4,
        workspaces_advanced: 2,
        workspaces_locked_out: 1,
        events: 12_000,
        days_restated: 3,
        max_lag_seconds: 42,
        metrics_published: 9,
        more_to_come: true,
    })
    .expect("serialises");
    assert_eq!(json["workspaces"], 4);
    assert_eq!(json["max_lag_seconds"], 42);
    assert_eq!(
        json["more_to_come"], true,
        "the tick row has to say whether the pass reached the end of the estate; without          it a sweep of the oldest page and a sweep of every workspace serialise the same"
    );
    assert_eq!(
        json["metrics_published"], 9,
        "the tick publishes the metric registry before it rolls anything up, and the \
         count belongs on the row so a permanently empty registry is visible from \
         `scheduler_tick.last_result`"
    );
}

// ── the alert evaluator's contracts ─────────────────────────────────────────

#[test]
fn auto_pause_protects_reputation_and_never_performance() {
    // The seeded registry is the authority. `UNSUB-SPIKE` and `REPLY-COLLAPSE`
    // are performance rules and ship with `action = 'none'`; if that ever
    // changes, a dip in reply rate would pause a campaign.
    let seeded = include_str!("../migrations/0110_protection_incident.sql");
    for line in seeded.lines() {
        if line.contains("'UNSUB-SPIKE'") || line.contains("'REPLY-COLLAPSE'") {
            // The action column is the second-to-last value on the rule's own
            // continuation line; assert the whole statement mentions 'none' for
            // these two by checking the block that follows.
            let index = seeded.find(line).expect("the line came from the file");
            let block = &seeded[index..seeded.len().min(index + 600)];
            assert!(
                block.contains("'none'"),
                "a performance rule must not carry an automatic action"
            );
        }
    }
}

#[test]
fn every_outcome_the_evaluator_can_reach_has_a_label_for_the_summary() {
    let now = chrono::Utc::now();
    let labels: Vec<&str> = [
        RuleOutcome::Clear,
        RuleOutcome::Warn,
        RuleOutcome::Acted {
            action: "pause_campaign".to_owned(),
            incident: None,
        },
        RuleOutcome::Raised { incident: None },
        RuleOutcome::InsufficientSample {
            sample: 3,
            required: 100,
        },
        RuleOutcome::Suppressed { until: now },
        RuleOutcome::Unmeasurable {
            reason: "owned elsewhere",
        },
    ]
    .iter()
    .map(RuleOutcome::label)
    .collect();

    assert_eq!(labels.len(), 7);
    let unique: std::collections::BTreeSet<&&str> = labels.iter().collect();
    assert_eq!(unique.len(), 7, "two outcomes share a label: {labels:?}");
}

#[test]
fn a_quarantine_outlasts_the_cooldown_of_the_rule_that_imposed_it() {
    // Releasing a mailbox back into rotation before the rule that removed it
    // could fire again turns an auto-pause into a flap.
    const { assert!(QUARANTINE_HOURS >= 6) };
    const { assert!(ACTIVE_WINDOW_HOURS >= QUARANTINE_HOURS) };
}

#[test]
fn a_rule_scope_keys_the_way_the_state_and_incident_tables_do() {
    let campaign = tp_domain::ids::CampaignId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let domain = tp_domain::ids::DomainId::new();

    assert_eq!(repo::RuleScope::Campaign(campaign).kind(), "campaign");
    assert_eq!(repo::RuleScope::Mailbox(mailbox).kind(), "mailbox");
    assert_eq!(repo::RuleScope::Domain(domain).kind(), "domain");
    assert_eq!(repo::RuleScope::Workspace.kind(), "workspace");

    assert_eq!(
        repo::RuleScope::Campaign(campaign).id(),
        campaign.as_uuid().to_string()
    );
    assert_eq!(repo::RuleScope::Workspace.uuid(), None);
}

// ── measures arithmetic, which the whole rollup rests on ────────────────────

#[test]
fn additive_measures_are_actually_additive() {
    let a = repo::Measures {
        attempted: 100,
        accepted: 95,
        hard_bounce: 3,
        opens_human: 12,
        ..repo::Measures::default()
    };
    let b = repo::Measures {
        attempted: 50,
        accepted: 49,
        hard_bounce: 1,
        clicks: 4,
        ..repo::Measures::default()
    };
    let sum = a.plus(&b);
    assert_eq!(sum.attempted, 150);
    assert_eq!(sum.accepted, 144);
    assert_eq!(sum.hard_bounce, 4);
    assert_eq!(sum.opens_human, 12);
    assert_eq!(sum.clicks, 4);

    // Order does not matter, which is what makes an out-of-order batch safe.
    assert_eq!(a.plus(&b), b.plus(&a));
}

#[test]
fn the_fact_sentinels_match_the_schemas_defaults() {
    // `fact_daily` defaults `campaign_id` and `variant_id` to the nil uuid and
    // `step_index` to -1. A read that used NULL instead would silently miss
    // every non-campaign row.
    assert_eq!(repo::NIL_UUID, uuid::Uuid::nil());
    assert_eq!(repo::NO_STEP, -1);

    let schema = include_str!("../migrations/0141_analytics_facts.sql");
    assert!(schema.contains("default '00000000-0000-0000-0000-000000000000'::uuid"));
    assert!(schema.contains("step_index             smallint not null default -1"));
}

// ── live database ───────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_metric_registry_publishes_against_the_real_schema() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");
    let now = chrono::Utc::now();

    // Publishing is an upsert of a constant, so it is safe to run twice.
    for metric in tp_app::services::analytics::METRICS {
        repo::upsert_metric(&mut conn, &metric.definition(), now)
            .await
            .expect("the definition publishes");
        repo::upsert_metric(&mut conn, &metric.definition(), now)
            .await
            .expect("publishing twice is idempotent");
    }

    let published = repo::list_metrics(&mut conn)
        .await
        .expect("the registry reads back");
    assert!(published.len() >= tp_app::services::analytics::METRICS.len());

    for row in &published {
        assert_eq!(
            row.definition_hash.len(),
            32,
            "{} has a hash the column constraint would reject",
            row.key
        );
    }

    let open = published
        .iter()
        .find(|row| row.key == "open_rate")
        .expect("open rate is published");
    assert!(!open.headline_allowed);
    assert_eq!(open.reliability, "low");
    assert!(open.caveat.is_some());
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_shipped_protection_rules_read_back_with_their_thresholds() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    // The built-in rules carry `workspace_id IS NULL` and are readable by any
    // tenant; a system scope sees them without needing a workspace to exist.
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let rules = repo::effective_protection_rules(&mut conn, tp_domain::ids::WorkspaceId::new())
        .await
        .expect("the registry reads");

    let bounce = rules
        .iter()
        .find(|rule| rule.code == "BOUNCE-CAMPAIGN")
        .expect("the campaign bounce rule ships");
    assert_eq!(bounce.action, "pause_campaign");
    assert!(bounce.auto_action_enabled);
    assert!(bounce.min_sample > 0, "a rule with no sample floor flaps");
    assert!(
        bounce.clear_threshold <= bounce.act_threshold,
        "hysteresis requires the clear condition below the trigger"
    );

    for code in ["UNSUB-SPIKE", "REPLY-COLLAPSE"] {
        let rule = rules
            .iter()
            .find(|rule| rule.code == code)
            .unwrap_or_else(|| panic!("{code} ships"));
        assert_eq!(
            rule.action, "none",
            "auto-pause protects reputation, never performance"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_first_pass_over_a_new_workspace_records_the_zone_of_its_days()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "first-pass")
        .await
        .workspace_id;
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut conn = scope.acquire(ctx.pool()).await?;

    let state = repo::rollup_state(&mut conn, workspace).await?;
    assert_eq!((state.rows_processed, state.batches), (0, 0));
    assert!(!repo::has_pending_events(&mut conn, workspace).await?);
    let zone = repo::reporting_zone(&mut conn, workspace).await?;
    assert!(zone.ok_or("the workspace exists")?.is_stale());

    let report = AnalyticsRollupTick::default()
        .roll_up_workspace(&ctx, workspace)
        .await?;
    assert!(!report.advanced, "there was nothing to count");
    let zone = repo::reporting_zone(&mut conn, workspace).await?;
    assert!(!zone.ok_or("the workspace exists")?.is_stale());
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_rollup_sweep_query_runs_against_the_real_schema() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    // The point is that the statement parses and plans against the real tables;
    // an empty instance legitimately returns no rows.
    let page = repo::workspace_ids_after(&mut conn, None, 10)
        .await
        .expect("the sweep query runs");
    assert!(page.len() <= 10);

    // The keyset arm too, which is the one the sweeps actually take. A null
    // cursor and a real one are different plans — `($1::uuid is null or id > $1)`
    // — and only the second is capable of reaching past the first page.
    let after = page.first().copied();
    let next = repo::workspace_ids_after(&mut conn, after, 10)
        .await
        .expect("the keyset arm of the sweep query runs");
    assert!(next.len() <= 10);
    if let Some(first) = after {
        assert!(
            next.iter().all(|id| *id > first),
            "the cursor arm returned a workspace at or before the cursor, so a sweep              resuming from it would re-visit what it has already swept"
        );
    }
}

/// The event and the scheduled send can commit before the SMTP diagnostics.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn accepted_attempts_and_first_contacts_survive_split_batches()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "transmissions")
        .await
        .workspace_id;
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let now = chrono::Utc::now();
    let day = now.date_naive();
    let campaign = tp_domain::ids::CampaignId::new();
    let lead = tp_domain::ids::LeadId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let plan = uuid::Uuid::now_v7();
    sqlx::query(
        "with c as (insert into campaign(id,workspace_id,name) values ($2,$1,'Delivery')),
          l as (insert into lead(id,workspace_id,email,email_normalized,email_sha256)
                values ($3,$1,'person@example.com','person@example.com',$6)),
          m as (insert into mailbox(id,workspace_id,email,provider)
                values ($4,$1,'sender@example.com','imap_smtp')),
          membership as (insert into campaign_lead(id,workspace_id,campaign_id,lead_id)
                         values ($7,$1,$2,$3))
         insert into scheduled_send(id,workspace_id,kind,campaign_id,lead_id,step_index,
             mailbox_id,scheduled_for,status,sent_at,last_smtp_code,claim_token,attempt_no,message_ids)
         values ($5,$1,'campaign_step',$2,$3,0,$4,$8,'sent',$8,250,$5,5,array['test@example.com'])"
    ).bind(workspace).bind(campaign).bind(lead).bind(mailbox).bind(plan)
        .bind(tp_db::repo::lead::sha256_of("person@example.com"))
        .bind(uuid::Uuid::now_v7()).bind(now).execute(&mut *tx).await?;

    let attempts: Vec<_> = (0..5).map(|_| uuid::Uuid::now_v7()).collect();
    sqlx::query(
        "insert into send_attempt (id, workspace_id, scheduled_send_id, attempt_no, claim_token,
             claim_epoch, mailbox_id, campaign_id, lead_id, mime_message_id, envelope_from,
             envelope_to, envelope_to_sha256, transport, started_at, outcome, smtp_code)
         select a,workspace_id,id,n::int,case when n=5 then id else a end,n,mailbox_id,
                campaign_id,lead_id,a::text,'sender@example.com','person@example.com',$3,
                'smtp',sent_at,case n when 1 then 'deferred' when 2 then 'rejected'
                    when 3 then 'indeterminate' when 4 then 'accepted' end,
                case n when 1 then 451 when 2 then 550 when 3 then 250 when 4 then 250 end
           from scheduled_send cross join unnest($2::uuid[]) with ordinality as x(a,n)
          where id=$1 and workspace_id=$4",
    )
    .bind(plan)
    .bind(&attempts)
    .bind(tp_db::repo::lead::sha256_of("person@example.com"))
    .bind(workspace)
    .execute(&mut *tx)
    .await?;
    let events: Vec<_> = (0..9).map(|_| uuid::Uuid::now_v7()).collect();
    sqlx::query(
        "insert into message_event (id,workspace_id,scheduled_send_id,send_attempt_id,occurred_at,
                 kind,mailbox_id,campaign_id,lead_id,step_index)
         select event_id,workspace_id,id,($2::uuid[])[case n when 6 then 1 when 7 then 2
                 when 8 then 4 when 9 then 4 else n::int end],sent_at,
                case n when 6 then 'deferred' when 7 then 'bounced'
                    when 8 then 'delivered' else 'sent' end, mailbox_id,campaign_id,lead_id,0
           from scheduled_send cross join unnest($3::uuid[]) with ordinality as x(event_id,n)
          where id=$1 and workspace_id=$4",
    )
    .bind(plan)
    .bind(&attempts)
    .bind(&events)
    .bind(workspace)
    .execute(&mut *tx)
    .await?;
    assert!(repo::try_rollup_lock(&mut tx, workspace).await?);
    for _ in 0..9 {
        let batch = repo::rollup_batch(&mut tx, workspace, "UTC", 1, now).await?;
        assert_eq!(batch.rows, 1);
    }
    assert!(!repo::has_pending_events(&mut tx, workspace).await?);
    for _ in 0..2 {
        repo::recompute_lead_measures(&mut tx, workspace, &[day], "UTC", now).await?;
    }
    for totals in [
        repo::workspace_totals(&mut tx, workspace, day, day).await?,
        repo::campaign_totals(&mut tx, workspace, campaign, day, day).await?,
    ] {
        assert_eq!(
            (totals.attempted, totals.accepted, totals.deferred),
            (5, 2, 1)
        );
        let rate = tp_app::services::analytics::spec("reply_rate").expect("reply rate metric");
        assert_eq!(rate.extract(&totals), (0, 1));
    }
    let counts: (i32, i32, i32, bool) = sqlx::query_as(
        "select sent_count, bounce_count, open_count, last_contacted_at is not null
           from lead where workspace_id = $1 and id = $2",
    )
    .bind(workspace)
    .bind(lead)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(
        counts,
        (2, 1, 0, true),
        "each event counts one time on its lead"
    );
    tx.rollback().await?;
    Ok(())
}

/// A reply and a label write no `message_event`, so they mark their day themselves.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_reply_after_the_last_send_still_reaches_the_daily_numbers()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "late-replies")
        .await
        .workspace_id;
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let now = chrono::Utc::now();
    let replied = now - chrono::Duration::days(1);
    let day = replied.date_naive();
    let campaign = tp_domain::ids::CampaignId::new();
    let lead = tp_domain::ids::LeadId::new();
    let thread = tp_domain::ids::ThreadId::new();
    let positive = tp_domain::ids::LeadLabelId::new();
    let negative = tp_domain::ids::LeadLabelId::new();
    sqlx::query(
        "with c as (insert into campaign(id,workspace_id,name) values ($2,$1,'Replies')),
          l as (insert into lead(id,workspace_id,email,email_normalized,email_sha256)
                values ($3,$1,'person@example.com','person@example.com',$7)),
          labels as (insert into lead_label(id,workspace_id,name,polarity)
                     values ($5,$1,'Keen','positive'), ($6,$1,'Cold','negative')),
          membership as (insert into campaign_lead(id,workspace_id,campaign_id,lead_id)
                         values ($8,$1,$2,$3))
         insert into thread(id,workspace_id,campaign_id,lead_id) values ($4,$1,$2,$3)",
    )
    .bind(workspace)
    .bind(campaign)
    .bind(lead)
    .bind(thread)
    .bind(positive)
    .bind(negative)
    .bind(tp_db::repo::lead::sha256_of("person@example.com"))
    .bind(uuid::Uuid::now_v7())
    .execute(&mut *tx)
    .await?;

    tp_db::repo::automation::stamp_reply(&mut tx, workspace, campaign, lead, replied, false)
        .await?;
    tp_db::repo::automation::count_reply(&mut tx, workspace, lead, replied).await?;
    let (counted,): (i32,) = sqlx::query_as("select reply_count from lead where id = $1")
        .bind(lead)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(counted, 1);

    // The label counts on the day of the reply, and a correction takes it back.
    for (label, expected) in [(positive, 1), (negative, 0)] {
        tp_db::repo::thread::set_label(&mut tx, workspace, thread, Some(label), "human", None)
            .await?;
        assert_eq!(
            repo::take_dirty_days(&mut tx, workspace, 10, now).await?,
            vec![day]
        );
        repo::recompute_lead_measures(&mut tx, workspace, &[day], "UTC", now).await?;
        let totals = repo::workspace_totals(&mut tx, workspace, day, day).await?;
        assert_eq!((totals.leads_replied, totals.leads_positive), (1, expected));
        assert!(
            repo::take_dirty_days(&mut tx, workspace, 10, now)
                .await?
                .is_empty()
        );
    }
    tx.rollback().await?;
    Ok(())
}

/// `GET /queue/stats` has no other test that sends its statements to PostgreSQL.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_queue_statistics_run_against_the_real_schema() -> Result<(), Box<dyn std::error::Error>>
{
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "queue-stats")
        .await
        .workspace_id;
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    tp_db::queue::inspect::stats(ctx.pool(), &scope, chrono::Utc::now()).await?;
    Ok(())
}

/// One workspace whose events a test writes with its own times and transactions.
struct Ledger {
    ctx: tp_app::AppCtx,
    workspace: tp_domain::ids::WorkspaceId,
    scope: tp_db::WorkspaceScope,
}

impl Ledger {
    async fn open(label: &str) -> Self {
        let ctx = common::TestCtx::on(common::require_database_url())
            .with_system_clock()
            .build();
        let workspace = common::register_owner(&ctx, label).await.workspace_id;
        Self {
            ctx,
            workspace,
            scope: tp_db::WorkspaceScope::system_for(workspace),
        }
    }

    async fn write(
        &self,
        conn: &mut sqlx::PgConnection,
        at: chrono::DateTime<chrono::Utc>,
        lead: Option<tp_domain::ids::LeadId>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "insert into message_event (id, workspace_id, occurred_at, kind, lead_id)
             values ($1, $2, $3, 'opened', $4)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(self.workspace)
        .bind(at)
        .bind(lead)
        .execute(conn)
        .await?;
        Ok(())
    }

    async fn roll_up(&self) -> Result<(), Box<dyn std::error::Error>> {
        AnalyticsRollupTick::default()
            .roll_up_workspace(&self.ctx, self.workspace)
            .await?;
        Ok(())
    }

    async fn totals(
        &self,
        from: chrono::NaiveDate,
        to: chrono::NaiveDate,
    ) -> Result<repo::Measures, tp_db::DbError> {
        let mut conn = self.scope.acquire(self.ctx.pool()).await?;
        repo::workspace_totals(&mut conn, self.workspace, from, to).await
    }

    async fn set_zone(&self, zone: &str) -> Result<(), Box<dyn std::error::Error>> {
        let mut conn = self.scope.acquire(self.ctx.pool()).await?;
        sqlx::query("update workspace set timezone = $2 where id = $1")
            .bind(self.workspace)
            .bind(zone)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }
}

/// A day, and an instant on it in UTC that is still the day before in Los Angeles.
fn evening_in_los_angeles() -> (chrono::NaiveDate, chrono::DateTime<chrono::Utc>) {
    let day = chrono::Utc::now().date_naive();
    (day, day.and_hms_opt(2, 37, 0).expect("valid").and_utc())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_event_that_commits_after_a_newer_one_is_counted()
-> Result<(), Box<dyn std::error::Error>> {
    let ledger = Ledger::open("late-commit").await;
    let now = chrono::Utc::now();
    let window = (
        now.date_naive() - chrono::Duration::days(1),
        now.date_naive(),
    );

    let mut slow = ledger.scope.begin(ledger.ctx.pool()).await?;
    ledger
        .write(&mut slow, now - chrono::Duration::milliseconds(8), None)
        .await?;
    let mut quick = ledger.scope.begin(ledger.ctx.pool()).await?;
    ledger.write(&mut quick, now, None).await?;
    quick.commit().await?;

    ledger.roll_up().await?;
    assert_eq!(
        ledger.totals(window.0, window.1).await?.opens_unclassified,
        1
    );

    slow.commit().await?;
    ledger.roll_up().await?;
    assert_eq!(
        ledger.totals(window.0, window.1).await?.opens_unclassified,
        2
    );

    ledger.roll_up().await?;
    assert_eq!(
        ledger.totals(window.0, window.1).await?.opens_unclassified,
        2,
        "a counted event leaves the queue"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_days_follow_the_time_zone_of_the_workspace() -> Result<(), Box<dyn std::error::Error>>
{
    let ledger = Ledger::open("zones").await;
    let (day, at) = evening_in_los_angeles();
    let before = day - chrono::Duration::days(1);
    let lead = tp_domain::ids::LeadId::new();
    let campaign = tp_domain::ids::CampaignId::new();

    let mut tx = ledger.scope.begin(ledger.ctx.pool()).await?;
    sqlx::query(
        "with c as (insert into campaign(id,workspace_id,name) values ($2,$1,'Zones')),
              l as (insert into lead(id,workspace_id,email,email_normalized,email_sha256)
                    values ($3,$1,'person@example.com','person@example.com',$4))
         insert into campaign_lead(id,workspace_id,campaign_id,lead_id,first_contacted_at,first_replied_at)
         values ($5,$1,$2,$3,$6,$6)",
    )
    .bind(ledger.workspace)
    .bind(campaign)
    .bind(lead)
    .bind(tp_db::repo::lead::sha256_of("person@example.com"))
    .bind(uuid::Uuid::now_v7())
    .bind(at)
    .execute(&mut *tx)
    .await?;
    ledger.write(&mut tx, at, Some(lead)).await?;
    repo::mark_dirty_at(&mut tx, ledger.workspace, at).await?;
    tx.commit().await?;

    for (zone, full, empty) in [
        ("UTC", day, before),
        ("America/Los_Angeles", before, day),
        ("UTC", day, before),
    ] {
        ledger.set_zone(zone).await?;
        ledger.roll_up().await?;
        let counted = ledger.totals(full, full).await?;
        assert_eq!(
            (counted.opens_unclassified, counted.leads_replied),
            (1, 1),
            "{zone}"
        );
        let other = ledger.totals(empty, empty).await?;
        assert_eq!(
            (other.opens_unclassified, other.leads_replied),
            (0, 0),
            "{zone}"
        );
    }

    let mut conn = ledger.scope.acquire(ledger.ctx.pool()).await?;
    let (opened,): (i32,) = sqlx::query_as("select open_count from lead where id = $1")
        .bind(lead)
        .fetch_one(&mut *conn)
        .await?;
    assert_eq!(opened, 1, "a new zone does not count the lead again");
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_new_zone_keeps_the_days_whose_events_are_deleted()
-> Result<(), Box<dyn std::error::Error>> {
    let ledger = Ledger::open("aged-out").await;
    let (day, at) = evening_in_los_angeles();
    let old = day - chrono::Duration::days(500);

    let mut tx = ledger.scope.begin(ledger.ctx.pool()).await?;
    sqlx::query(
        "insert into fact_daily_workspace (workspace_id, day, attempted, accepted, updated_at)
         values ($1, $2, 7, 6, now())",
    )
    .bind(ledger.workspace)
    .bind(old)
    .execute(&mut *tx)
    .await?;
    for days_ago in 0..3 {
        ledger
            .write(&mut tx, at - chrono::Duration::days(days_ago), None)
            .await?;
    }
    tx.commit().await?;

    for zone in [
        "UTC",
        "America/Los_Angeles",
        "Asia/Yerevan",
        "America/Los_Angeles",
        "UTC",
        "Pacific/Auckland",
        "Pacific/Honolulu",
    ] {
        ledger.set_zone(zone).await?;
        ledger.roll_up().await?;
        let all = ledger.totals(old, day).await?;
        assert_eq!(
            (all.attempted, all.accepted, all.opens_unclassified),
            (7, 6, 3),
            "{zone}"
        );
        assert_eq!(ledger.totals(old, old).await?.accepted, 6, "{zone}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn warmup_emails_reach_the_daily_numbers() -> Result<(), Box<dyn std::error::Error>> {
    let ledger = Ledger::open("warmup-days").await;
    let now = chrono::Utc::now();
    let day = now.date_naive();
    let ids: Vec<_> = (0..7).map(|_| uuid::Uuid::now_v7()).collect();

    let mut tx = ledger.scope.begin(ledger.ctx.pool()).await?;
    sqlx::query(
        "insert into mailbox(id,workspace_id,email,provider)
         values ($2,$1,'a@one.example','imap_smtp'), ($3,$1,'b@two.example','imap_smtp')",
    )
    .bind(ledger.workspace)
    .bind(ids[0])
    .bind(ids[1])
    .execute(&mut *tx)
    .await?;
    sqlx::query("insert into warmup_pool(id,workspace_id,name) values ($2,$1,'Pool')")
        .bind(ledger.workspace)
        .bind(ids[2])
        .execute(&mut *tx)
        .await?;
    for (pairing, delivery, days_ago, status) in
        [(ids[3], ids[4], 0, "sent"), (ids[5], ids[6], 1, "failed")]
    {
        sqlx::query(
            "with p as (
                 insert into warmup_pairing(id,workspace_id,recipient_workspace_id,pool_id,
                     sender_mailbox_id,recipient_mailbox_id,paired_on,sender_domain,recipient_domain)
                 values ($2,$1,$1,$4,$5,$6,$7,'one.example','two.example'))
             insert into warmup_delivery(id,workspace_id,recipient_workspace_id,sender_id,
                 recipient_id,pairing_id,pool_id,purpose,status,sent_at)
             values ($3,$1,$1,$5,$6,$2,$4,'pair',$8,$9)",
        )
        .bind(ledger.workspace)
        .bind(pairing)
        .bind(delivery)
        .bind(ids[2])
        .bind(ids[0])
        .bind(ids[1])
        .bind(day - chrono::Duration::days(days_ago))
        .bind(status)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    repo::mark_dirty_at(&mut tx, ledger.workspace, now).await?;
    tx.commit().await?;

    for _ in 0..2 {
        ledger.roll_up().await?;
        let totals = ledger.totals(day, day).await?;
        assert_eq!((totals.warmup_attempted, totals.warmup_accepted), (2, 1));
    }
    let mut conn = ledger.scope.acquire(ledger.ctx.pool()).await?;
    let sender = tp_domain::ids::MailboxId::from_uuid(ids[0]);
    let totals = repo::mailbox_totals(&mut conn, ledger.workspace, sender, day, day).await?;
    assert_eq!((totals.warmup_attempted, totals.warmup_accepted), (2, 1));
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_zone_must_be_known_to_this_program_and_to_postgresql()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let mut conn = tp_db::WorkspaceScope::system().acquire(ctx.pool()).await?;
    for (zone, known) in [
        ("Europe/Paris", true),
        ("Asia/Calcutta", true),
        ("UTC", true),
        ("Mars/Olympus", false),
        ("", false),
    ] {
        assert_eq!(
            tp_db::repo::workspace::is_known_zone(&mut conn, zone).await?,
            known,
            "{zone}"
        );
    }
    Ok(())
}
