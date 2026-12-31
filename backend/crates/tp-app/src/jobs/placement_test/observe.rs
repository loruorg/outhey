use chrono::{DateTime, Utc};
use tp_db::queue::enqueue;
use tp_db::repo::{mailbox, warmup as repo};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::WorkspaceId;
use tp_mail::imap::{self, ImapSession};
use uuid::Uuid;

use super::{Delivery, db, delivery_job, find, refresh};
use crate::AppCtx;
use crate::jobs::mailbox_sync::{SyncRunner, imap_endpoint, preserved_headers};
use crate::jobs::registry::{JobError, Outcome};
use crate::jobs::warmup_send::RescuePayload;
use crate::services::domain::egress_guard;
use crate::services::mailbox::mail_tls;
use crate::services::warmup::rescue;

#[derive(Debug, Default)]
struct AppliedFlags {
    read: bool,
    important: bool,
}

#[derive(Debug)]
struct Observation {
    location: &'static str,
    folder: Option<String>,
    authentication: Option<String>,
    rescued: bool,
    flags: AppliedFlags,
    reply: bool,
}

fn imap_error<T>(_: T) -> JobError {
    JobError::retryable(
        "placement_imap",
        "Check the receiving mailbox connection and permissions.",
    )
}

fn search_key(mime_id: &str) -> Result<String, JobError> {
    if mime_id.is_empty()
        || !mime_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'.' | b'-' | b'_'))
    {
        return Err(JobError::permanent(
            "invalid_message_id",
            "Start a new placement test.",
        ));
    }
    Ok(format!("HEADER Message-ID \"<{mime_id}>\""))
}

async fn locate(
    session: &mut ImapSession,
    d: &Delivery,
    settings: Option<&repo::SettingRow>,
) -> Result<Option<Observation>, JobError> {
    let mime_id = d.mime_id.as_deref().ok_or_else(|| imap_error(()))?;
    let key = search_key(mime_id)?;
    let folders = imap::folders::discover(session).await.map_err(imap_error)?;
    let mut locations = vec![("inbox", "INBOX".to_owned())];
    if let Some(spam) = folders.spam {
        locations.push(("spam", spam));
    }
    if let Some(archive) = folders.archive {
        locations.push(("other_folder", archive));
    }
    for (location, folder) in locations {
        imap::fetch::select(session, &folder)
            .await
            .map_err(imap_error)?;
        let found = session.inner().uid_search(&key).await.map_err(imap_error)?;
        let Some(uid) = found.into_iter().next() else {
            continue;
        };
        let Some(hit) = imap::fetch::fetch_headers(session, &uid.to_string())
            .await
            .map_err(imap_error)?
            .into_iter()
            .find(|row| {
                imap::fetch::message_id_from_headers(&row.headers).as_deref() == Some(mime_id)
            })
        else {
            continue;
        };
        let authentication = if d.workspace_id == d.recipient_workspace_id {
            preserved_headers(&hit.headers)
                .remove("Authentication-Results")
                .map(|value| value.chars().take(2048).collect())
        } else {
            None
        };
        let mut observation = Observation {
            location,
            folder: Some(folder),
            authentication,
            rescued: false,
            flags: AppliedFlags::default(),
            reply: false,
        };
        if let Some(settings) = settings {
            let selected = |pct: i16| rescue::selected(d.id, u16::try_from(pct).unwrap_or(0));
            observation.reply = d.parent_id.is_none() && selected(settings.reply_rate_pct);
            // A failed optional action cannot erase an observed placement.
            if settings.read_emulation && selected(settings.open_rate_pct) {
                observation.flags.read = imap::actions::mark_seen(session, &[uid]).await.is_ok();
                if !observation.flags.read {
                    tracing::warn!(delivery_id=%d.id,"Warmup message could not be marked as read");
                }
            }
            if selected(settings.mark_important_pct) {
                observation.flags.important =
                    imap::actions::add_flags(session, &[uid], &["\\Flagged"])
                        .await
                        .is_ok();
                if !observation.flags.important {
                    tracing::warn!(delivery_id=%d.id,"Warmup message could not be flagged");
                }
            }
            if location == "spam" && selected(settings.spam_protection_pct) {
                let caps = session.capabilities().await.unwrap_or_default();
                let can_move = imap::actions::supports_move(&caps);
                if can_move || imap::actions::supports_uidplus(&caps) {
                    observation.rescued =
                        imap::actions::move_messages(session, &[uid], "INBOX", can_move)
                            .await
                            .is_ok();
                }
            }
        }
        return Ok(Some(observation));
    }
    Ok(None)
}

async fn inspect(ctx: &AppCtx, d: &Delivery) -> Result<Option<Observation>, JobError> {
    let ws = d.recipient_workspace_id;
    let mut conn = WorkspaceScope::system_for(ws)
        .acquire(ctx.pool())
        .await
        .map_err(db)?;
    let row = mailbox::find(&mut conn, ws, d.recipient_id)
        .await
        .map_err(db)?
        .filter(|row| row.status.permits_sending() && row.retired_at.is_none())
        .ok_or_else(|| {
            JobError::permanent("seed_unavailable", "Reconnect the receiving mailbox.")
        })?;
    let settings = if let Some(pool) = d.pool_id {
        let settings = repo::settings(&mut conn, ws, d.recipient_id)
            .await
            .map_err(db)?;
        if !settings.enabled || settings.pool_id != Some(pool) {
            return Err(JobError::permanent(
                "warmup_disabled",
                "The receiving mailbox left this pool.",
            ));
        }
        Some(settings)
    } else {
        None
    };
    let credentials = SyncRunner::new(ctx.clone())
        .imap_credentials(&mut conn, ws, &row)
        .await?;
    drop(conn);
    let guard = egress_guard(ctx.config()).map_err(imap_error)?;
    let tls = mail_tls(ctx.config()).await.map_err(imap_error)?;
    let mut session =
        ImapSession::connect(guard.as_ref(), &tls, &imap_endpoint(&row)?, &credentials)
            .await
            .map_err(imap_error)?;
    let result = locate(&mut session, d, settings.as_ref()).await;
    session.logout().await;
    result
}

pub(crate) async fn observe(
    ctx: &AppCtx,
    ws: WorkspaceId,
    payload: &RescuePayload,
) -> Result<Outcome, JobError> {
    let Some(d) = find(ctx, ws, payload.warmup_message_id, "sent").await? else {
        return Ok(Outcome::NoOp("already_resolved"));
    };
    if d.recipient_id != payload.recipient_mailbox_id {
        return Err(imap_error(()));
    }
    let result = match inspect(ctx, &d).await {
        Ok(observed) => observed,
        Err(error) => {
            let mut conn = WorkspaceScope::system_for(ws)
                .acquire(ctx.pool())
                .await
                .map_err(db)?;
            sqlx::query("update warmup_delivery set failure=$3 where workspace_id=$1 and id=$2 and placement is null")
                .bind(ws.as_uuid()).bind(d.id).bind(error.code()).execute(&mut *conn).await.map_err(db)?;
            return Err(error);
        }
    };
    let attempts = d.attempts.saturating_add(1);
    let observation = match result {
        Some(observation) => observation,
        None if attempts < rescue::MAX_PROBE_ATTEMPTS => {
            let mut conn = WorkspaceScope::system_for(ws)
                .acquire(ctx.pool())
                .await
                .map_err(db)?;
            sqlx::query("update warmup_delivery set attempts=$3,failure=null where workspace_id=$1 and id=$2")
                .bind(ws.as_uuid())
                .bind(d.id)
                .bind(attempts)
                .execute(&mut *conn)
                .await
                .map_err(db)?;
            let delay = rescue::next_probe_delay(u16::try_from(attempts).unwrap_or(1));
            return Ok(Outcome::Snooze {
                after: delay.to_std().map_err(db)?,
                reason: "waiting_for_delivery",
            });
        }
        None => Observation {
            location: "undelivered",
            folder: None,
            authentication: None,
            rescued: false,
            flags: AppliedFlags::default(),
            reply: false,
        },
    };
    save(ctx, &d, payload.sent_at, &observation).await?;
    refresh(ctx, &d, payload.sent_at).await?;
    Ok(Outcome::Done)
}

async fn save(
    ctx: &AppCtx,
    d: &Delivery,
    at: DateTime<Utc>,
    observation: &Observation,
) -> Result<(), JobError> {
    let ws = d.workspace_id;
    let mut tx = WorkspaceScope::system_for(ws)
        .begin(ctx.pool())
        .await
        .map_err(db)?;
    sqlx::query(
        "update warmup_delivery set placement=$3,folder=$4,resolved_at=$5,attempts=attempts+1,failure=null
                  where workspace_id=$1 and id=$2 and placement is null",
    )
    .bind(ws.as_uuid())
    .bind(d.id)
    .bind(observation.location)
    .bind(observation.folder.as_deref())
    .bind(ctx.now())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if d.pool_id.is_some() {
        let id = repo::WarmupMessageId::from_uuid(d.id);
        repo::record_placement(
            &mut tx,
            d.recipient_workspace_id,
            id,
            at,
            observation.location,
            observation.folder.as_deref(),
            observation.authentication.as_deref(),
            ctx.now(),
        )
        .await
        .map_err(db)?;
        if observation.flags.read || observation.flags.important {
            sqlx::query(
                "update warmup_message set
                marked_read_at=case when $4 then $6 else marked_read_at end,
                marked_important_at=case when $5 then $6 else marked_important_at end
                where workspace_id=$1 and id=$2 and sent_at=$3",
            )
            .bind(ws.as_uuid())
            .bind(d.id)
            .bind(at)
            .bind(observation.flags.read)
            .bind(observation.flags.important)
            .bind(ctx.now())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        if observation.rescued {
            repo::record_rescue(&mut tx, d.recipient_workspace_id, id, at, ctx.now())
                .await
                .map_err(db)?;
        }
    }
    if observation.reply {
        schedule_reply(ctx, d, &mut tx).await?;
    }
    tx.commit().await.map_err(tp_db::DbError::from).map_err(db)
}

async fn schedule_reply(
    ctx: &AppCtx,
    d: &Delivery,
    tx: &mut sqlx::PgConnection,
) -> Result<(), JobError> {
    let ws = d.recipient_workspace_id;
    WorkspaceScope::system_for(ws)
        .apply(tx, true)
        .await
        .map_err(db)?;
    let id = Uuid::now_v7();
    let inserted=sqlx::query(
        "insert into warmup_delivery
        (id,workspace_id,recipient_workspace_id,sender_id,recipient_id,parent_id,pool_id,purpose,created_at)
        select $1,recipient_workspace_id,workspace_id,recipient_id,sender_id,id,pool_id,'reply',$4
        from warmup_delivery where id=$2 and recipient_workspace_id=$3 and purpose='pair' and placement is not null
        on conflict (parent_id) do nothing"
    ).bind(id).bind(d.id).bind(ws.as_uuid()).bind(ctx.now()).execute(&mut *tx).await.map_err(db)?;
    if inserted.rows_affected() == 1 {
        let job = delivery_job(
            ws,
            id,
            d.recipient_id,
            ctx.now() + chrono::Duration::minutes(12),
        );
        enqueue(&mut *tx, &job).await.map_err(db)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_accepts_only_generated_message_ids() {
        assert!(search_key("probe@example.org").is_ok());
        assert!(search_key("probe@example.org\"\r\nNOOP").is_err());
    }
}
