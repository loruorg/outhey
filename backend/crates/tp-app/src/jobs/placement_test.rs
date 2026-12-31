//! Both manual seed tests and warmup use a durable send reservation.
//! The queue holds IDs only. The worker reads both current mailbox records
//! before it opens a connection.

mod observe;
mod transmit;

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_db::DbError;
use tp_db::queue::{Enqueue, enqueue};
use tp_db::repo::warmup::{self as repo, NewPairing};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, WarmupPoolId, WorkspaceId};
use uuid::Uuid;

use super::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::AppCtx;

pub(crate) use observe::observe;

const KIND: &str = "warmup.deliver";

#[derive(Debug, sqlx::FromRow)]
struct Delivery {
    id: Uuid,
    workspace_id: WorkspaceId,
    recipient_workspace_id: WorkspaceId,
    sender_id: MailboxId,
    recipient_id: MailboxId,
    pairing_id: Option<repo::WarmupPairingId>,
    pool_id: Option<WarmupPoolId>,
    parent_id: Option<Uuid>,
    parent_mime_id: Option<String>,
    created_at: DateTime<Utc>,
    attempts: i16,
    mime_id: Option<String>,
}

async fn find(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    id: Uuid,
    status: &str,
) -> Result<Option<Delivery>, JobError> {
    let mut conn = WorkspaceScope::system_for(workspace)
        .acquire(ctx.pool())
        .await
        .map_err(db)?;
    sqlx::query_as::<_, Delivery>(
        "select d.id, d.workspace_id, d.recipient_workspace_id, d.sender_id, d.recipient_id,
                d.pairing_id, d.pool_id, d.parent_id, parent.mime_id as parent_mime_id,
                d.created_at, d.attempts, d.mime_id
           from warmup_delivery d left join warmup_delivery parent on parent.id=d.parent_id
          where d.workspace_id=$1 and d.id=$2 and d.status=$3 and d.placement is null",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .bind(status)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)
}

fn db<T>(_: T) -> JobError {
    JobError::retryable(
        "warmup_storage",
        "Check the database connection and migrations.",
    )
}

fn delivery_job(workspace: WorkspaceId, id: Uuid, sender: MailboxId, at: DateTime<Utc>) -> Enqueue {
    Enqueue::new(KIND, at)
        .for_workspace(workspace)
        .deduped_on(format!("{KIND}:{id}"))
        .locked_on(format!("mailbox:{sender}"))
        .with_payload(serde_json::json!({"delivery_id":id}))
}

pub(crate) async fn schedule_pairs(
    conn: &mut PgConnection,
    rows: &[NewPairing],
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    for (position, row) in rows.iter().enumerate() {
        let id = Uuid::now_v7();
        let inserted = sqlx::query(
            "insert into warmup_delivery
             (id,workspace_id,recipient_workspace_id,sender_id,recipient_id,pairing_id,pool_id,purpose,created_at)
             select $1,workspace_id,recipient_workspace_id,sender_mailbox_id,recipient_mailbox_id,id,pool_id,'pair',$4
               from warmup_pairing where id=$2 and workspace_id=$3 on conflict (pairing_id) do nothing"
        ).bind(id).bind(row.id.as_uuid()).bind(row.workspace_id.as_uuid()).bind(now)
        .execute(&mut *conn).await?;
        if inserted.rows_affected() != 0 {
            let delay = i64::try_from(position).unwrap_or(200).saturating_mul(6);
            let at = now + chrono::Duration::minutes(delay);
            enqueue(
                &mut *conn,
                &delivery_job(row.workspace_id, id, row.sender_mailbox_id, at),
            )
            .await?;
        }
    }
    Ok(())
}

/// The caller's transaction holds the idempotency reservation for the request.
/// A test can only reach another connected, active mailbox in this workspace.
pub async fn schedule_seed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    sender: MailboxId,
    recipient: MailboxId,
    now: DateTime<Utc>,
) -> Result<Option<Uuid>, DbError> {
    let id = Uuid::now_v7();
    let inserted = sqlx::query(
        "insert into warmup_delivery
         (id,workspace_id,recipient_workspace_id,sender_id,recipient_id,purpose,created_at)
         select $1,$2,$2,s.id,r.id,'seed',$5 from mailbox s join mailbox r on r.workspace_id=s.workspace_id
          where s.workspace_id=$2 and s.id=$3 and r.id=$4 and s.id<>r.id
            and s.status='active' and r.status='active'
            and s.deleted_at is null and r.deleted_at is null and s.retired_at is null and r.retired_at is null",
    ).bind(id).bind(workspace.as_uuid()).bind(sender.as_uuid()).bind(recipient.as_uuid())
        .bind(now).execute(&mut *conn).await?;
    if inserted.rows_affected() == 0 {
        return Ok(None);
    }
    enqueue(&mut *conn, &delivery_job(workspace, id, sender, now)).await?;
    Ok(Some(id))
}

/// Sent copies and received probes do not belong in a lead's conversation.
pub(crate) async fn belongs_to_pool(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    mime_id: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "select exists(select 1 from warmup_delivery
          where mime_id=$3 and ((workspace_id=$1 and sender_id=$2)
                          or (recipient_workspace_id=$1 and recipient_id=$2)))",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(mime_id.trim_matches(['<', '>']))
    .fetch_one(conn)
    .await?)
}

#[derive(Debug)]
pub(super) struct Deliver;

#[async_trait]
impl JobHandler for Deliver {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let ws = job
            .workspace_id
            .ok_or_else(|| JobError::permanent("missing_workspace", "Select a workspace."))?;
        let id = job
            .payload
            .get("delivery_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| {
                JobError::permanent("invalid_delivery", "Create a new placement test.")
            })?;
        let Some(delivery) = find(ctx, ws, id, "queued").await? else {
            return Ok(Outcome::NoOp("already_claimed"));
        };
        match transmit::deliver(ctx, &delivery).await {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                if !error.is_retryable() {
                    let mut conn = WorkspaceScope::system_for(ws)
                        .acquire(ctx.pool())
                        .await
                        .map_err(db)?;
                    sqlx::query(
                        "update warmup_delivery set status='skipped', failure=$3
                          where workspace_id=$1 and id=$2 and status='queued'",
                    )
                    .bind(ws.as_uuid())
                    .bind(id)
                    .bind(error.code())
                    .execute(&mut *conn)
                    .await
                    .map_err(db)?;
                }
                Err(error)
            }
        }
    }

    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(3))
    }
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Quarantine
    }
}

async fn refresh(ctx: &AppCtx, delivery: &Delivery, at: DateTime<Utc>) -> Result<(), JobError> {
    if let Some(pool) = delivery.pool_id {
        for (workspace, mailbox) in [
            (delivery.workspace_id, delivery.sender_id),
            (delivery.recipient_workspace_id, delivery.recipient_id),
        ] {
            let mut conn = WorkspaceScope::system_for(workspace)
                .acquire(ctx.pool())
                .await
                .map_err(db)?;
            if mailbox == delivery.recipient_id {
                repo::refresh_receive_capacity(
                    &mut conn,
                    workspace,
                    mailbox,
                    ctx.now().date_naive(),
                )
                .await
                .map_err(db)?;
            }
            let composition = repo::pool_composition(&mut conn, workspace, pool)
                .await
                .map_err(db)?;
            repo::recompute_daily_stat(
                &mut conn,
                workspace,
                mailbox,
                at.date_naive(),
                composition,
                None,
            )
            .await
            .map_err(db)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_smtp_lease_never_replays() {
        assert!(!Deliver.on_lease_expiry().is_automatic());
    }

    #[test]
    fn delivery_is_serialized_per_sender_and_deduplicated_per_message() {
        let sender = MailboxId::new();
        let workspace = WorkspaceId::new();
        let id = Uuid::now_v7();
        let first = delivery_job(workspace, id, sender, Utc::now());
        let second = delivery_job(workspace, Uuid::now_v7(), sender, Utc::now());
        assert_eq!(first.kind, Deliver.kind());
        assert_eq!(first.lock_key, second.lock_key);
        assert_ne!(first.dedupe_key, second.dedupe_key);
        assert_eq!(first.payload, serde_json::json!({"delivery_id":id}));
    }
}
