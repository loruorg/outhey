use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use tp_db::queue::{Enqueue, enqueue};
use tp_db::repo::{mailbox, warmup as repo};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, WorkspaceId};
use tp_mail::mime::{Mailbox, OutboundMessage, mint_message_id};

use super::{Delivery, db, refresh};
use crate::AppCtx;
use crate::jobs::registry::{JobError, Outcome};
use crate::jobs::send_email::send::{SendExecutor, build_envelope, smtp_endpoint};
use crate::jobs::warmup_send::{RESCUE_KIND, RescuePayload, WARM_HEADER};
use crate::services::suppression::{Subject, SuppressionService};
use crate::services::warmup::rescue;

fn gated(reason: &'static str) -> JobError {
    JobError::permanent(
        reason,
        "Check the mailbox connection, warmup settings and daily limits.",
    )
}

async fn eligible(
    ctx: &AppCtx,
    d: &Delivery,
    ws: WorkspaceId,
    id: MailboxId,
) -> Result<mailbox::MailboxRow, JobError> {
    let mut conn = WorkspaceScope::system_for(ws)
        .acquire(ctx.pool())
        .await
        .map_err(db)?;
    let row = mailbox::find(&mut conn, ws, id)
        .await
        .map_err(db)?
        .ok_or_else(|| gated("mailbox_removed"))?;
    if !row.status.permits_sending()
        || row.retired_at.is_some()
        || row.circuit_state == "open"
        || row.cooling_until.is_some_and(|until| until > ctx.now())
    {
        return Err(gated("mailbox_paused"));
    }
    if let Some(pool) = d.pool_id {
        let active: bool = sqlx::query_scalar(
            "select exists(
              select 1 from warmup_setting s join warmup_pool_member m using (mailbox_id,workspace_id,pool_id)
              join warmup_pool p on p.id=s.pool_id
              where s.workspace_id=$1 and s.mailbox_id=$2 and s.enabled and s.pool_id=$3
                and m.state='active' and m.left_at is null and p.archived_at is null)"
        ).bind(ws.as_uuid()).bind(id.as_uuid()).bind(pool.as_uuid()).fetch_one(&mut *conn).await.map_err(db)?;
        if !active {
            return Err(gated("warmup_disabled"));
        }
    }
    Ok(row)
}

struct Letter {
    mime_id: String,
    tag: String,
    mac: String,
    bytes: Vec<u8>,
}

fn compose(
    ctx: &AppCtx,
    d: &Delivery,
    from: &str,
    to: &str,
    tag: String,
) -> Result<Letter, JobError> {
    let (_, domain) = from.split_once('@').ok_or_else(|| gated("bad_address"))?;
    let mime_id = mint_message_id(domain);
    let ring = ctx.keyring().ok_or_else(|| gated("missing_key"))?;
    let mut key = [0_u8; 32];
    ring.master(ring.active())
        .and_then(|master| master.derive_bytes(b"outhey/warmup/v1", &mut key))
        .map_err(|_| gated("missing_key"))?;
    let mut signer = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| gated("invalid_key"))?;
    signer.update(mime_id.as_bytes());
    let mac = hex::encode(signer.finalize().into_bytes());
    let (subject, body) = if d.pool_id.is_none() {
        (
            "Inbox placement test",
            "Outhey sent this message to check which folder received it. Leave it in this folder until the check is complete.",
        )
    } else if d.parent_id.is_some() {
        (
            "Re: Mailbox delivery check",
            "The receiving mailbox found your message. This reply completes the delivery check.",
        )
    } else {
        (
            "Mailbox delivery check",
            "Both mailboxes take part in an Outhey warmup pool. You can stop these messages in Warmup.",
        )
    };
    let bytes = OutboundMessage {
        message_id: mime_id.clone(),
        from: Some(Mailbox::new(from)),
        to: vec![Mailbox::new(to)],
        subject: subject.to_owned(),
        text_body: Some(format!("{body}\n\n{tag}")),
        in_reply_to: d.parent_mime_id.clone(),
        references: d.parent_mime_id.iter().cloned().collect(),
        date: Some(ctx.now().timestamp()),
        headers: vec![
            (WARM_HEADER.to_owned(), mac.clone()),
            ("Auto-Submitted".to_owned(), "auto-generated".to_owned()),
        ],
        ..OutboundMessage::default()
    }
    .build()
    .map_err(|_| gated("message_invalid"))?;
    Ok(Letter {
        mime_id,
        tag,
        mac,
        bytes,
    })
}

// A committed claim makes an ambiguous timeout safe. No second attempt
// can reach DATA, even if the first worker disappeared before saving the reply.
async fn claim(
    ctx: &AppCtx,
    d: &Delivery,
    letter: &Letter,
    at: DateTime<Utc>,
) -> Result<bool, JobError> {
    let mut tx = WorkspaceScope::system_for(d.workspace_id)
        .begin(ctx.pool())
        .await
        .map_err(db)?;
    if let Some(pool) = d.pool_id {
        if d.created_at.date_naive() != at.date_naive() {
            return Err(gated("day_ended"));
        }
        // Serialize reservations in both directions. The workspace policy
        // permits either participant to count deliveries for its own mailbox.
        let mut locks = [d.sender_id, d.recipient_id];
        locks.sort_unstable();
        for mailbox_id in locks {
            sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind(mailbox_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }
        let setting = repo::settings(&mut tx, d.workspace_id, d.sender_id)
            .await
            .map_err(db)?;
        if setting.pool_id != Some(pool) || !setting.enabled {
            return Err(gated("warmup_disabled"));
        }
        let prior = mailbox::accrued_ramp_days_before(
            &mut tx,
            d.workspace_id,
            d.sender_id,
            at.date_naive(),
        )
        .await
        .map_err(db)?;
        let cap = crate::services::warmup::daily_cap(&setting, prior, at.date_naive());
        let available=sqlx::query_scalar::<_,bool>(
            "select count(*) < $3 from warmup_delivery where workspace_id=$1 and sender_id=$2 and pool_id is not null
                 and created_at >= $4::date and status in ('sending','sent','unknown')"
        ).bind(d.workspace_id.as_uuid()).bind(d.sender_id.as_uuid()).bind(i64::from(cap))
            .bind(at.date_naive()).fetch_one(&mut *tx).await.map_err(db)?;
        if !available {
            return Err(gated("daily_cap"));
        }
        let recipient_scope = WorkspaceScope::system_for(d.recipient_workspace_id);
        recipient_scope.apply(&mut tx, true).await.map_err(db)?;
        let room=sqlx::query_scalar::<_,bool>(
            "select exists(select 1 from warmup_setting s where s.workspace_id=$1 and s.mailbox_id=$2
               and s.pool_id=$3 and s.enabled and floor(s.daily_limit*s.receive_cap_multiplier) >
               (select count(*) from warmup_delivery where recipient_workspace_id=$1 and recipient_id=$2 and pool_id is not null
                and created_at >= $4::date and status in ('sending','sent','unknown')))"
        ).bind(d.recipient_workspace_id.as_uuid()).bind(d.recipient_id.as_uuid()).bind(pool.as_uuid())
            .bind(at.date_naive()).fetch_one(&mut *tx).await.map_err(db)?;
        WorkspaceScope::system_for(d.workspace_id)
            .apply(&mut tx, true)
            .await
            .map_err(db)?;
        if !room {
            return Err(gated("receive_cap"));
        }
    }
    let result = sqlx::query(
        "update warmup_delivery set status='sending',mime_id=$3,sent_at=$4
          where workspace_id=$1 and id=$2 and status='queued'",
    )
    .bind(d.workspace_id.as_uuid())
    .bind(d.id)
    .bind(&letter.mime_id)
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit()
        .await
        .map_err(tp_db::DbError::from)
        .map_err(db)?;
    Ok(result.rows_affected() == 1)
}

pub(super) async fn deliver(ctx: &AppCtx, d: &Delivery) -> Result<Outcome, JobError> {
    if ctx.config().egress.offline_mode {
        return Err(gated("offline_mode"));
    }
    let sender = eligible(ctx, d, d.workspace_id, d.sender_id).await?;
    let recipient = eligible(ctx, d, d.recipient_workspace_id, d.recipient_id).await?;
    let scope = WorkspaceScope::system_for(d.workspace_id);
    let subject = Subject {
        key: d.id.to_string(),
        email: Some(recipient.email.clone()),
        company_domain: None,
    };
    if !SuppressionService::new(ctx.clone())
        .guard(&scope, d.workspace_id, &[subject], None)
        .await
        .map_err(db)?
        .is_empty()
    {
        return Err(gated("suppressed"));
    }
    let mut conn = scope.acquire(ctx.pool()).await.map_err(db)?;
    let executor = SendExecutor::new(ctx.clone());
    let credentials = executor
        .open_credentials(&mut conn, d.workspace_id, &sender)
        .await
        .ok_or_else(|| gated("credential_missing"))?;
    drop(conn);
    let tag = if d.pool_id.is_some() {
        let mut recv = WorkspaceScope::system_for(d.recipient_workspace_id)
            .acquire(ctx.pool())
            .await
            .map_err(db)?;
        repo::current_filter_tag(&mut recv, d.recipient_workspace_id, d.recipient_id)
            .await
            .map_err(db)?
            .ok_or_else(|| gated("tag_missing"))?
            .0
    } else {
        String::new()
    };
    let letter = compose(ctx, d, &sender.email, &recipient.email, tag)?;
    let envelope = build_envelope(&sender.email, std::slice::from_ref(&recipient.email))
        .map_err(|_| gated("bad_address"))?;
    if sender.smtp_security.as_deref() == Some("none") {
        return Err(gated("tls_required"));
    }
    let endpoint = smtp_endpoint(&sender).map_err(|_| gated("bad_smtp_settings"))?;
    let transport = executor
        .transport()
        .await
        .map_err(|_| gated("smtp_unavailable"))?;
    let mut smtp = transport
        .connect(&endpoint, &credentials)
        .await
        .map_err(|_| gated("smtp_connect"))?;
    let at = ctx.now();
    if !claim(ctx, d, &letter, at).await? {
        return Ok(Outcome::NoOp("already_claimed"));
    }
    let status =
        match tokio::time::timeout(endpoint.timeout, smtp.send(&envelope, &letter.bytes)).await {
            Ok(Ok(result)) if result.accepted => "sent",
            Ok(Ok(_)) => "failed",
            _ => "unknown",
        };
    let result = record(ctx, d, &letter, at, status).await;
    smtp.finish().await;
    result
}

async fn record(
    ctx: &AppCtx,
    d: &Delivery,
    letter: &Letter,
    at: DateTime<Utc>,
    status: &str,
) -> Result<Outcome, JobError> {
    let ws = d.workspace_id;
    let mut tx = WorkspaceScope::system_for(ws)
        .begin(ctx.pool())
        .await
        .map_err(db)?;
    sqlx::query(
        "update warmup_delivery set status=$3 where workspace_id=$1 and id=$2 and status='sending'",
    )
    .bind(ws.as_uuid())
    .bind(d.id)
    .bind(status)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if d.pool_id.is_some() {
        tp_db::repo::analytics::mark_dirty_at(&mut tx, ws, at)
            .await
            .map_err(db)?;
    }
    if status != "sent" {
        tx.commit()
            .await
            .map_err(tp_db::DbError::from)
            .map_err(db)?;
        return Err(gated(if status == "failed" {
            "smtp_refused"
        } else {
            "smtp_outcome_unknown"
        }));
    }
    sqlx::query(
        "update mailbox set first_send_at=coalesce(first_send_at,$3),last_success_at=$3
                 where workspace_id=$1 and id=$2",
    )
    .bind(ws.as_uuid())
    .bind(d.sender_id.as_uuid())
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let next = at + rescue::next_probe_delay(0);
    record_pool(&mut tx, d, letter, at, next).await?;
    let payload = RescuePayload {
        warmup_message_id: d.id,
        sent_at: at,
        recipient_mailbox_id: d.recipient_id,
    };
    let job = Enqueue::new(RESCUE_KIND, next)
        .for_workspace(ws)
        .locked_on(format!("placement:{}", d.id))
        .deduped_on(format!("placement:{}", d.id))
        .with_payload(serde_json::json!(payload));
    enqueue(&mut *tx, &job).await.map_err(db)?;
    tx.commit()
        .await
        .map_err(tp_db::DbError::from)
        .map_err(db)?;
    refresh(ctx, d, at).await?;
    Ok(Outcome::Done)
}

async fn record_pool(
    tx: &mut sqlx::PgConnection,
    d: &Delivery,
    letter: &Letter,
    at: DateTime<Utc>,
    next: DateTime<Utc>,
) -> Result<(), JobError> {
    let ws = d.workspace_id;
    if let Some(pool) = d.pool_id {
        let id = repo::WarmupMessageId::from_uuid(d.id);
        let parent = d.parent_id.map(repo::WarmupMessageId::from_uuid);
        let row = repo::NewWarmupMessage {
            id,
            workspace_id: ws,
            recipient_workspace_id: d.recipient_workspace_id,
            pool_id: pool,
            pairing_id: d.pairing_id,
            sender_mailbox_id: d.sender_id,
            recipient_mailbox_id: d.recipient_id,
            thread_root_id: parent.unwrap_or(id),
            in_reply_to_id: parent,
            depth: if parent.is_some() { 2 } else { 1 },
            message_id: letter.mime_id.clone(),
            parent_message_id: d.parent_mime_id.clone(),
            filter_tag: letter.tag.clone(),
            warm_header_hmac: letter.mac.clone(),
            subject_template_key: None,
            body_template_key: None,
            carries_tracking_domain: false,
            tracking_domain_id: None,
            sent_at: at,
            send_status: "sent".to_owned(),
            send_error: None,
            next_probe_at: Some(next),
        };
        repo::insert_message(tx, &row).await.map_err(db)?;
        if let Some(parent_id) = d.parent_id {
            WorkspaceScope::system_for(d.recipient_workspace_id)
                .apply(tx, true)
                .await
                .map_err(db)?;
            sqlx::query("update warmup_message m set replied_at=$3,reply_message_id=$4
                from warmup_delivery p where m.workspace_id=$1 and p.id=$2 and m.id=p.id and m.sent_at=p.sent_at")
                .bind(d.recipient_workspace_id.as_uuid()).bind(parent_id).bind(at).bind(d.id).execute(&mut *tx).await.map_err(db)?;
            WorkspaceScope::system_for(ws)
                .apply(tx, true)
                .await
                .map_err(db)?;
        }
        if let Some(pairing) = d.pairing_id {
            sqlx::query(
                "update warmup_pairing set sent_count=sent_count+1 where workspace_id=$1 and id=$2",
            )
            .bind(ws.as_uuid())
            .bind(pairing.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        sqlx::query(
            "insert into mailbox_daily (workspace_id,mailbox_id,local_day,local_day_tz,warmup_sent)
             select $1,$2,($3::timestamptz at time zone tz)::date,tz,1
             from (select coalesce((select campaign_limit_reset_tz from workspace_preference where workspace_id=$1),'UTC') as tz) x
             on conflict (mailbox_id,local_day) do update set warmup_sent=mailbox_daily.warmup_sent+1,updated_at=now()"
        ).bind(ws.as_uuid()).bind(d.sender_id.as_uuid()).bind(at).execute(&mut *tx).await.map_err(db)?;
    }
    Ok(())
}
