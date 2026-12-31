//! These fixtures never commit, so a worker cannot pick up a test message.

mod common;

use tp_app::jobs::placement_test::schedule_seed;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, WorkspaceId};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn a_seed_enters_the_queue_only_for_two_live_mailboxes_in_one_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&common::require_database_url()).await?;
    let mut tx = pool.begin().await?;
    let user = Uuid::now_v7();
    let workspace = WorkspaceId::new();
    let other = WorkspaceId::new();
    let sender = MailboxId::new();
    let recipient = MailboxId::new();
    let foreign = MailboxId::new();
    sqlx::query(
        "insert into app_user (id,email,name,status) values ($1,$2,'Mailbox test','active')",
    )
    .bind(user)
    .bind(format!("seed-{user}@example.invalid"))
    .execute(&mut *tx)
    .await?;
    for id in [workspace, other] {
        sqlx::query(
            "insert into workspace(id,name,slug,owner_user_id) values ($1,'Mailbox tests',$2,$3)",
        )
        .bind(id.as_uuid())
        .bind(format!("seed-{id}"))
        .bind(user)
        .execute(&mut *tx)
        .await?;
    }
    for (id, ws) in [
        (sender, workspace),
        (recipient, workspace),
        (foreign, other),
    ] {
        sqlx::query(
            "insert into mailbox(id,workspace_id,email,provider,status,imap_host,smtp_host)
            values($1,$2,$3,'imap_smtp','active','imap.example.invalid','smtp.example.invalid')",
        )
        .bind(id.as_uuid())
        .bind(ws.as_uuid())
        .bind(format!("{id}@example.invalid"))
        .execute(&mut *tx)
        .await?;
    }
    WorkspaceScope::system_for(workspace)
        .apply(&mut tx, true)
        .await?;
    let now = chrono::Utc::now();
    for blocked in [sender, foreign] {
        assert!(
            schedule_seed(&mut tx, workspace, sender, blocked, now)
                .await?
                .is_none()
        );
    }
    let id = schedule_seed(&mut tx, workspace, sender, recipient, now)
        .await?
        .ok_or("missing seed")?;
    sqlx::query("update mailbox set status='paused' where workspace_id=$1 and id=$2")
        .bind(workspace.as_uuid())
        .bind(recipient.as_uuid())
        .execute(&mut *tx)
        .await?;
    assert!(
        schedule_seed(&mut tx, workspace, sender, recipient, now)
            .await?
            .is_none()
    );
    let payloads = sqlx::query_scalar::<_, serde_json::Value>(
        "select payload from job where workspace_id=$1 and kind='warmup.deliver'",
    )
    .bind(workspace.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    assert_eq!(payloads, vec![serde_json::json!({"delivery_id":id})]);
    tx.rollback().await?;
    Ok(())
}
