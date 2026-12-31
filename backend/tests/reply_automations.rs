//! Exercise a matched reply, including the inbox commit and a worker retry.

mod common;

use serde_json::json;
use tp_app::JobEnvelope;
use tp_app::jobs::automation_run;
use tp_app::services::inbox::{InboundMessage, InboxService, Ingested};
use tp_db::WorkspaceScope;
use tp_db::repo::{automation, lead};
use tp_domain::ids::{AutomationId, CampaignId, JobId, LeadId, MailboxId, UserId, WorkspaceId};
use uuid::Uuid;

const ADDRESS: &str = "alex@example.com";
const ORIGINAL: &str = "<original@example.com>";

async fn seed(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    owner: UserId,
) -> Result<MailboxId, Box<dyn std::error::Error>> {
    let campaign = CampaignId::new();
    let lead = LeadId::new();
    let mailbox = MailboxId::new();
    let sender = lead::normalize_email(ADDRESS)?;
    sqlx::query("insert into campaign (id, workspace_id, name) values ($1, $2, 'Tour')")
        .bind(campaign)
        .bind(workspace)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "insert into lead (id, workspace_id, email, email_normalized, email_sha256)
                 values ($1, $2, $3, $3, $4)",
    )
    .bind(lead)
    .bind(workspace)
    .bind(&sender.normalized)
    .bind(&sender.sha256)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "insert into campaign_lead (id, workspace_id, campaign_id, lead_id, state)
                 values ($1, $2, $3, $4, 'in_sequence')",
    )
    .bind(Uuid::now_v7())
    .bind(workspace)
    .bind(campaign)
    .bind(lead)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, imap_host, smtp_host)
             values ($1, $2, $3, 'imap_smtp', 'active', 'imap.example.org', 'smtp.example.org')",
    )
    .bind(mailbox)
    .bind(workspace)
    .bind(format!("sender-{mailbox}@example.org"))
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "insert into scheduled_send (id, workspace_id, kind, campaign_id, lead_id, step_index,
            mailbox_id, scheduled_for, status, sent_at, attempt_no, message_ids)
          values ($1,$2,'campaign_step',$3,$4,0,$5,now(),'sent',now(),1,array[$6]),
                 ($7,$2,'campaign_step',$3,$4,1,$5,now(),'planned',null,0,'{}')",
    )
    .bind(Uuid::now_v7())
    .bind(workspace)
    .bind(campaign)
    .bind(lead)
    .bind(mailbox)
    .bind(ORIGINAL.trim_matches(['<', '>']))
    .bind(Uuid::now_v7())
    .execute(&mut *conn)
    .await?;
    let rule = automation::Rule {
        id: AutomationId::new(),
        name: "Route a reply".to_owned(),
        enabled: true,
        revision: 0,
        definition: json!({
            "trigger": "reply", "require_all": true,
            "conditions": [{"field":"body","operator":"contains","value":"price"}],
            "actions": [
                {"kind":"assign","user_id":owner},
                {"kind":"task","title":"Answer {{sender}}","due_hours":1},
                {"kind":"draft","text":"Thanks for asking."}
            ],
            "otherwise": []
        }),
    };
    automation::save(conn, workspace, &rule).await?;
    Ok(mailbox)
}

fn pricing_reply(mailbox: MailboxId) -> InboundMessage {
    InboundMessage {
        mailbox_id: Some(mailbox),
        message_id: Some("<reply@example.com>".to_owned()),
        in_reply_to: Some(ORIGINAL.to_owned()),
        from_email: ADDRESS.to_owned(),
        to_emails: vec!["sender@example.org".to_owned()],
        text_body: Some("What is your price?".to_owned()),
        ..InboundMessage::default()
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn a_worker_retry_cannot_duplicate_a_task_or_draft() -> Result<(), Box<dyn std::error::Error>>
{
    let ctx = common::TestCtx::on(common::require_database_url())
        .with_system_clock()
        .build();
    let owner = common::register_owner(&ctx, "reply-rule").await;
    let workspace = owner.workspace_id;
    let scope = WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let mailbox = seed(&mut tx, workspace, owner.user.id).await?;
    tx.commit().await?;
    let inbox = InboxService::new(ctx.clone());
    let reply = pricing_reply(mailbox);
    let (one, two) = tokio::join!(
        inbox.ingest(workspace, &reply),
        inbox.ingest(workspace, &reply)
    );
    let ((
        Ingested::Stored {
            thread_id: thread, ..
        },
        Ingested::Duplicate,
    )
    | (
        Ingested::Duplicate,
        Ingested::Stored {
            thread_id: thread, ..
        },
    )) = (one?, two?)
    else {
        return Err("a duplicate reply must not open another conversation".into());
    };
    let previous = inbox.classify(workspace, thread, &reply, &[], None).await?;
    let current = inbox.classify(workspace, thread, &reply, &[], None).await?;
    let successor: Option<tp_domain::ids::ClassificationId> = sqlx::query_scalar(
        "select superseded_by from classification where workspace_id = $1 and id = $2",
    )
    .bind(workspace)
    .bind(previous)
    .fetch_one(&mut *scope.acquire(ctx.pool()).await?)
    .await?;
    assert_eq!(successor, Some(current));
    let mut conn = scope.acquire(ctx.pool()).await?;
    let (id, payload) = sqlx::query_as::<_, (JobId, serde_json::Value)>(
        "select id, payload from job where workspace_id = $1 and kind = 'automation.run'",
    )
    .bind(workspace)
    .fetch_one(&mut *conn)
    .await?;
    let state: String =
        sqlx::query_scalar("select state from campaign_lead where workspace_id = $1")
            .bind(workspace)
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(state, "replied");
    let stopped: bool = sqlx::query_scalar(
        "select status = 'skipped' and skip_reason = 'replied'
         from scheduled_send where workspace_id = $1 and step_index = 1",
    )
    .bind(workspace)
    .fetch_one(&mut *conn)
    .await?;
    assert!(stopped);
    let mut job = JobEnvelope {
        id,
        payload,
        kind: "automation.run".to_owned(),
        workspace_id: Some(WorkspaceId::new()),
        attempt: 1,
    };
    let worker = automation_run::handler();
    worker.run(&ctx, &job).await?;
    assert!(automation::history(&mut conn, workspace).await?.is_empty());
    job.workspace_id = Some(workspace);
    worker.run(&ctx, &job).await?;
    job.attempt = 2;
    worker.run(&ctx, &job).await?;
    let runs = automation::history(&mut conn, workspace).await?;
    assert_eq!(runs.len(), 1);
    assert!(runs.first().is_some_and(|run| run.matched));
    let tasks = sqlx::query_scalar::<_, String>(
        "select title from task where workspace_id = $1 and assignee_user_id = $2",
    )
    .bind(workspace)
    .bind(owner.user.id)
    .fetch_all(&mut *conn)
    .await?;
    assert_eq!(tasks, vec!["Answer alex@example.com"]);
    let notes = sqlx::query_scalar::<_, String>(
        "select body from thread_note where workspace_id = $1 and thread_id = $2",
    )
    .bind(workspace)
    .bind(thread)
    .fetch_all(&mut *conn)
    .await?;
    assert_eq!(notes, vec!["Suggested reply\nThanks for asking."]);
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn reply_webhooks_follow_subscriptions_even_with_rules_paused()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::TestCtx::on(common::require_database_url())
        .with_system_clock()
        .build();
    let owner = common::register_owner(&ctx, "reply-hook").await;
    let workspace = owner.workspace_id;
    let scope = WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let mailbox = seed(&mut tx, workspace, owner.user.id).await?;
    sqlx::query("update automation set enabled = false where workspace_id = $1")
        .bind(workspace)
        .execute(&mut *tx)
        .await?;
    let personal = Uuid::now_v7();
    let automatic = Uuid::now_v7();
    for (endpoint, kind) in [
        (personal, "reply_received"),
        (automatic, "auto_reply_received"),
    ] {
        sqlx::query(
            "insert into webhook (id, workspace_id, url, campaign_id)
             select $2, workspace_id, 'https://example.invalid/receiver', id
             from campaign where workspace_id = $1",
        )
        .bind(workspace)
        .bind(endpoint)
        .execute(&mut *tx)
        .await?;
        sqlx::query("insert into webhook_subscription (webhook_id, event_type) values ($1, $2)")
            .bind(endpoint)
            .bind(kind)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let inbox = InboxService::new(ctx.clone());
    for (endpoint, auto) in [(personal, false), (automatic, true)] {
        let reply = InboundMessage {
            mailbox_id: Some(mailbox),
            message_id: Some(format!("<{endpoint}@example.com>")),
            in_reply_to: Some(ORIGINAL.to_owned()),
            from_email: ADDRESS.to_owned(),
            to_emails: vec!["sender@example.org".to_owned()],
            subject: Some("Private subject".to_owned()),
            text_body: Some("Private answer".to_owned()),
            auto_submitted: auto.then(|| "auto-replied".to_owned()),
            ..InboundMessage::default()
        };
        let Ingested::Stored {
            thread_id,
            message_id,
            ..
        } = inbox.ingest(workspace, &reply).await?
        else {
            return Err("missing reply".into());
        };
        assert!(matches!(
            inbox.ingest(workspace, &reply).await?,
            Ingested::Duplicate
        ));
        let queued = sqlx::query_as::<_, (Uuid, serde_json::Value)>(
            "select (j.payload->>'webhook_id')::uuid, e.data from job j
             join event e on e.workspace_id = j.workspace_id and e.id = (j.payload->>'event_id')::uuid
             where j.workspace_id = $1 and j.kind = 'webhook.deliver' and e.resource_id = $2",
        )
        .bind(workspace)
        .bind(message_id)
        .fetch_all(&mut *scope.acquire(ctx.pool()).await?)
        .await?;
        let [(destination, data)] = queued.as_slice() else {
            return Err("a reply must queue exactly one matching webhook".into());
        };
        assert_eq!(*destination, endpoint);
        assert_eq!(data["thread_id"], json!(thread_id));
        assert_eq!(data["message_id"], json!(message_id));
        assert_eq!(data["mailbox_id"], json!(mailbox));
        assert!(data["lead_id"].is_string() && data["campaign_id"].is_string());
        assert!(data["received_at"].is_string());
        assert_eq!(data.as_object().map(serde_json::Map::len), Some(6));
    }
    Ok(())
}

#[tokio::test]
async fn unlimited_instance_calls_do_not_need_a_database() -> Result<(), Box<dyn std::error::Error>>
{
    use tp_db::repo::ai_prompt;
    let pool =
        sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://127.0.0.1:1/unused")?;
    let now = chrono::Utc::now();
    assert!(ai_prompt::reserve_instance_call(&pool, now, 0).await?);
    assert!(
        ai_prompt::instance_limit_resets_at(&pool, now, 0)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn instance_limit_resets_at_utc_month_start() -> Result<(), Box<dyn std::error::Error>> {
    use tp_db::repo::ai_prompt;
    let ctx = common::ctx_with_database(common::require_database_url());
    let mut tx = ctx.pool().begin().await?;
    let first = "2400-01-01T00:00:00Z".parse()?;
    let last = "2400-01-31T23:59:59Z".parse()?;
    let next = "2400-02-01T00:00:00Z".parse()?;
    assert!(
        ai_prompt::instance_limit_resets_at(&mut *tx, first, 2)
            .await?
            .is_none()
    );
    assert!(ai_prompt::reserve_instance_call(&mut *tx, first, 2).await?);
    assert!(ai_prompt::reserve_instance_call(&mut *tx, last, 2).await?);
    assert_eq!(
        ai_prompt::instance_limit_resets_at(&mut *tx, last, 2).await?,
        Some(next)
    );
    assert!(!ai_prompt::reserve_instance_call(&mut *tx, last, 2).await?);
    assert!(ai_prompt::reserve_instance_call(&mut *tx, last, 3).await?);
    assert!(
        ai_prompt::instance_limit_resets_at(&mut *tx, next, 1)
            .await?
            .is_none()
    );
    assert!(ai_prompt::reserve_instance_call(&mut *tx, next, 1).await?);
    tx.rollback().await?;
    Ok(())
}
