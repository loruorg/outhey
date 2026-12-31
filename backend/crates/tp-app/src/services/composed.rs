//! Human mail shares the SMTP transport and claim fence with campaigns.

use std::time::Duration;

use chrono::{NaiveDate, TimeDelta};
use tp_db::DbError;
use tp_db::repo::{file, mailbox, message, scheduled_send as sends, thread};
use tp_domain::ids::{FileId, MessageId, ScheduledMessageId, ThreadId};
use tp_mail::mime::{Attachment, Mailbox, OutboundMessage, mint_message_id};

use super::{
    Assembled, Delivery, Disposition, SendError, SendExecutor, build_envelope, smtp_endpoint,
};
use crate::AppCtx;
use crate::jobs::registry::{JobError, Outcome};
use crate::services::billing::{BillingError, BillingService};
use crate::services::campaign::parse_tz;
use crate::services::inbox::normalise_subject;
use crate::services::message::{MessageError, MessageService, ScheduledMessageRow};
use crate::services::workspace::Tenant;

struct Claimed {
    token: sends::Claim,
    local_day: NaiveDate,
    plan: sends::ScheduledSendRow,
    mailbox: mailbox::MailboxRow,
}

enum ClaimResult {
    Ready(Box<Claimed>),
    Wait(Duration),
    Gone,
}

fn retry(_: DbError) -> JobError {
    JobError::retryable("outbox_read_failed", "Cannot read the outbox. Try again.")
}

pub(crate) async fn dispatch(
    ctx: &AppCtx,
    tenant: &Tenant,
    worker: uuid::Uuid,
    id: ScheduledMessageId,
) -> Result<Outcome, JobError> {
    let service = MessageService::new(ctx.clone());
    let draft = match service
        .get_scheduled(&tenant.scope, tenant.workspace_id, id)
        .await
    {
        Ok(draft) if draft.cancelled_at.is_none() => draft,
        Ok(_) | Err(MessageError::NotFound) => return Ok(Outcome::Done),
        Err(_) => {
            return Err(JobError::retryable(
                "outbox_unavailable",
                "Check the outbox connection.",
            ));
        }
    };
    let claim = match reserve(ctx, tenant, worker, &draft).await? {
        ClaimResult::Gone => return Ok(Outcome::Done),
        ClaimResult::Wait(after) => {
            return Ok(Outcome::Snooze {
                after,
                reason: "mailbox_unavailable",
            });
        }
        ClaimResult::Ready(claim) => *claim,
    };
    let executor = SendExecutor::new(ctx.clone());
    let mailbox_id = claim.mailbox.id;
    let token = claim.token;
    let local_day = claim.local_day;
    let (packet, mut copy) = match executor.assemble_composed(tenant, id, claim).await {
        Ok(packet) => packet,
        Err(error) => {
            executor
                .release_mailbox_day(tenant, mailbox_id, local_day)
                .await;
            executor
                .write_failed(tenant, &token, error.code(), &error.to_string(), None)
                .await;
            return Ok(Outcome::Done);
        }
    };
    let report = executor
        .transmit(tenant, &token, &Delivery { mailbox_id }, local_day, packet)
        .await
        .map_err(|_| {
            JobError::permanent(
                "outbox_delivery_unknown",
                "Check the sending mailbox before retrying.",
            )
        })?;
    match report.disposition {
        Disposition::Sent { .. } => {
            copy.occurred_at = ctx.now();
            copy.sent_at = Some(copy.occurred_at);
            save_copy(ctx, tenant, copy).await.map_err(|_| {
                JobError::permanent(
                    "outbox_copy_failed",
                    "The mail server accepted the message. Check its sent copy before retrying.",
                )
            })?;
        }
        Disposition::NotAttempted { .. } => {
            let mut conn = tenant.scope.acquire(ctx.pool()).await.map_err(retry)?;
            if let Some(row) = sends::find(&mut conn, tenant.workspace_id, token.send_id)
                .await
                .map_err(retry)?
                && row.status == "deferred"
            {
                return Ok(Outcome::Snooze {
                    after: Duration::from_mins(1),
                    reason: "mailbox_unavailable",
                });
            }
        }
        Disposition::Failed { .. } | Disposition::Indeterminate { .. } => {}
    }
    Ok(Outcome::Done)
}

async fn reserve(
    ctx: &AppCtx,
    tenant: &Tenant,
    worker: uuid::Uuid,
    draft: &ScheduledMessageRow,
) -> Result<ClaimResult, JobError> {
    let workspace = tenant.workspace_id;
    let now = ctx.now();
    let mut tx = tenant.scope.begin(ctx.pool()).await.map_err(retry)?;
    let Some(plan) = sends::lock_for_claim(&mut tx, workspace, draft.scheduled_send_id, now)
        .await
        .map_err(retry)?
    else {
        // An edit may have moved the job, or a cancellation may hold the row.
        let current = sends::find(&mut tx, workspace, draft.scheduled_send_id)
            .await
            .map_err(retry)?;
        return Ok(match current {
            Some(row) if matches!(row.status.as_str(), "planned" | "deferred") => {
                let next = row.deferred_until.unwrap_or(row.scheduled_for);
                ClaimResult::Wait(
                    (next - now)
                        .to_std()
                        .unwrap_or_default()
                        .max(Duration::from_secs(2)),
                )
            }
            _ => ClaimResult::Gone,
        });
    };
    if !matches!(plan.kind.as_str(), "manual" | "reply" | "forward")
        || plan.mailbox_id != draft.mailbox_id
        || plan.campaign_id.is_some()
    {
        return Err(JobError::permanent(
            "outbox_mismatch",
            "Check the mailbox and the message type.",
        ));
    }
    let mailbox = mailbox::find(&mut tx, workspace, plan.mailbox_id)
        .await
        .map_err(retry)?
        .ok_or_else(|| JobError::permanent("mailbox_missing", "Reconnect the mailbox."))?;
    let zone = parse_tz(&mailbox.send_window_timezone)
        .map_err(|_| JobError::permanent("mailbox_timezone", "Set a valid mailbox time zone."))?;
    let local_day = now.with_timezone(&zone).date_naive();
    if let Some(last) = sends::last_send_from_mailbox(&mut tx, workspace, mailbox.id)
        .await
        .map_err(retry)?
    {
        let gap = TimeDelta::minutes(i64::from(mailbox.min_gap_across_campaigns_minutes));
        if let Ok(wait) = (last + gap - now).to_std()
            && !wait.is_zero()
        {
            return Ok(ClaimResult::Wait(wait));
        }
    }
    if let Err(error) = crate::entitlement::enforce::sends(
        &mut tx,
        BillingService::new(ctx.clone()).enabled(),
        workspace,
        now,
        1,
    )
    .await
    {
        if let BillingError::Db(error) = error {
            return Err(retry(error));
        }
        return Ok(ClaimResult::Wait(Duration::from_hours(1)));
    }
    let slot = sends::reserve_mailbox_day(
        &mut tx,
        workspace,
        mailbox.id,
        local_day,
        &mailbox.send_window_timezone,
        mailbox.daily_campaign_limit,
        now,
    )
    .await
    .map_err(retry)?;
    if !slot.granted {
        return Ok(ClaimResult::Wait(Duration::from_mins(15)));
    }
    let token = sends::commit_claim(
        &mut tx,
        workspace,
        plan.id,
        worker,
        now + TimeDelta::minutes(5),
        now,
    )
    .await
    .map_err(retry)?
    .ok_or_else(|| JobError::retryable("outbox_contended", "The outbox changed. Try again."))?;
    tx.commit().await.map_err(DbError::from).map_err(retry)?;
    Ok(ClaimResult::Ready(Box::new(Claimed {
        token,
        local_day,
        plan,
        mailbox,
    })))
}

impl SendExecutor {
    async fn attachments(
        &self,
        tenant: &Tenant,
        draft: &ScheduledMessageRow,
    ) -> Result<Vec<Attachment>, SendError> {
        if draft.attachment_file_ids.is_empty() {
            return Ok(Vec::new());
        }
        let workspace = tenant.workspace_id;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let mut files = Vec::new();
        for file_id in &draft.attachment_file_ids {
            files.push(
                file::find(&mut conn, workspace, FileId::from_uuid(*file_id))
                    .await?
                    .filter(|row| {
                        row.kind == "attachment"
                            && row.storage_backend == "local"
                            && matches!(row.scan_state.as_str(), "skipped" | "clean")
                            && row.expires_at.is_none_or(|expiry| expiry > self.now())
                    })
                    .ok_or(SendError::Missing(
                        "Remove the unavailable attachment and try again.",
                    ))?,
            );
        }
        drop(conn);
        let mut attachments = Vec::new();
        let mut bytes = 0_i64;
        for file in files {
            bytes = bytes.saturating_add(file.byte_size);
            if bytes > 20 * 1024 * 1024 {
                return Err(SendError::Missing(
                    "Use attachments smaller than 20 MB in total.",
                ));
            }
            let content = tokio::fs::read(file.storage_key)
                .await
                .map_err(|_| SendError::Missing("Reattach the missing file."))?;
            attachments.push(Attachment {
                filename: file.filename,
                content_type: file.content_type,
                content,
                content_id: None,
            });
        }
        Ok(attachments)
    }

    fn composed_message(
        &self,
        sender: &mailbox::MailboxRow,
        draft: &ScheduledMessageRow,
        parent: Option<message::MessageRow>,
        attachments: Vec<Attachment>,
    ) -> Result<OutboundMessage, SendError> {
        let domain = sender
            .email
            .split_once('@')
            .ok_or(SendError::Missing("Check the sender address."))?
            .1;
        let from = sender.sender_name().map_or_else(
            || Mailbox::new(sender.email.clone()),
            |name| Mailbox::named(name, sender.email.clone()),
        );
        Ok(OutboundMessage {
            message_id: mint_message_id(domain),
            from: Some(from),
            reply_to: sender.reply_to.iter().cloned().map(Mailbox::new).collect(),
            to: draft.to_emails.iter().cloned().map(Mailbox::new).collect(),
            cc: draft.cc_emails.iter().cloned().map(Mailbox::new).collect(),
            subject: draft.subject.clone().unwrap_or_default(),
            text_body: draft.body_text.clone(),
            html_body: Some(draft.body_html.clone()),
            in_reply_to: parent.as_ref().and_then(|row| row.mime_message_id.clone()),
            references: parent.map(|row| row.reference_ids).unwrap_or_default(),
            date: Some(self.now().timestamp()),
            attachments,
            ..OutboundMessage::default()
        })
    }

    async fn assemble_composed(
        &self,
        tenant: &Tenant,
        id: ScheduledMessageId,
        claim: Claimed,
    ) -> Result<(Assembled, message::NewMessage), SendError> {
        let workspace = tenant.workspace_id;
        let sender = claim.mailbox;
        if !sender.sending_blockers(self.now()).is_empty() {
            return Err(SendError::Missing(
                "Check the sending mailbox before retrying.",
            ));
        }
        // The claim prevents edits and cancellations. Fetch the final body now.
        let service = MessageService::new(self.ctx.clone());
        let draft = service
            .get_scheduled(&tenant.scope, workspace, id)
            .await
            .map_err(|_| SendError::Missing("The outbox message is unavailable."))?;
        if draft.cancelled_at.is_some()
            || draft.scheduled_send_id != claim.plan.id
            || draft.mailbox_id != sender.id
        {
            return Err(SendError::Missing("Check the scheduled message."));
        }
        let recipient = draft
            .to_emails
            .first()
            .cloned()
            .ok_or(SendError::Missing("Add a recipient."))?;
        let recipients: Vec<_> = draft
            .to_emails
            .iter()
            .chain(&draft.cc_emails)
            .chain(&draft.bcc_emails)
            .cloned()
            .collect();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let parent = if let Some(parent_id) = draft.in_reply_to_message_id
            && claim.plan.kind == "reply"
        {
            message::find(&mut conn, workspace, MessageId::from_uuid(parent_id))
                .await?
                .filter(|row| row.mailbox_id == Some(sender.id) && row.thread_id == draft.thread_id)
        } else {
            None
        };
        let credentials = self
            .open_credentials(&mut conn, workspace, &sender)
            .await
            .ok_or(SendError::Missing("Reconnect the mailbox."))?;
        let signing = self.load_signing_keys(&mut conn, workspace, &sender).await;
        drop(conn);
        let attachments = self.attachments(tenant, &draft).await?;
        service
            .refuse_suppressed(&tenant.scope, workspace, &recipients)
            .await
            .map_err(|_| SendError::Missing("Check the suppression list for all recipients."))?;
        let message = self.composed_message(&sender, &draft, parent, attachments)?;
        let message_id = message.message_id.clone();
        let raw = message
            .build()
            .map_err(|_| SendError::Missing("Check the message headers and recipients."))?;
        let envelope = build_envelope(&sender.email, &recipients).map_err(SendError::Content)?;
        let mut copy =
            message::NewMessage::inbound(workspace, sender.id, &sender.email, self.now());
        copy.direction = message::MessageDirection::Outbound;
        copy.received_at = None;
        copy.thread_id = draft.thread_id;
        copy.lead_id = draft.lead_id;
        copy.scheduled_send_id = Some(claim.plan.id);
        copy.mime_message_id = Some(message_id.clone());
        copy.in_reply_to = message.in_reply_to;
        copy.reference_ids = message.references;
        copy.to_emails = draft.to_emails;
        copy.cc_emails = draft.cc_emails;
        copy.subject_normalised = draft.subject.as_deref().map(normalise_subject);
        copy.subject = draft.subject;
        copy.snippet = draft
            .body_text
            .as_deref()
            .map(|body| body.chars().take(400).collect());
        copy.body_text = draft.body_text;
        copy.body_html = Some(draft.body_html);
        copy.has_attachments = !draft.attachment_file_ids.is_empty();
        Ok((
            Assembled {
                row: claim.plan,
                recipient,
                message_id,
                raw,
                envelope,
                endpoint: smtp_endpoint(&sender)?,
                envelope_from: sender.email,
                envelope_to: recipients,
                credentials,
                signing,
                warnings: Vec::new(),
            },
            copy,
        ))
    }
}

async fn save_copy(
    ctx: &AppCtx,
    tenant: &Tenant,
    mut copy: message::NewMessage,
) -> Result<(), DbError> {
    let workspace = tenant.workspace_id;
    let mut tx = tenant.scope.begin(ctx.pool()).await?;
    let thread_id = if let Some(thread_id) = copy.thread_id {
        thread_id
    } else {
        let id = ThreadId::new();
        thread::insert(
            &mut tx,
            &thread::NewThread {
                id,
                workspace_id: workspace,
                subject: copy.subject.clone(),
                subject_normalised: copy.subject_normalised.clone(),
                lead_id: copy.lead_id,
                campaign_id: None,
                mailbox_id: copy.mailbox_id,
                provider_thread_id: None,
                folder: if copy.lead_id.is_some() {
                    thread::ThreadFolder::Primary
                } else {
                    thread::ThreadFolder::Others
                },
                match_method: thread::MatchMethod::Manual,
                match_confidence: None,
                match_signal_count: 0,
            },
        )
        .await?;
        copy.thread_id = Some(id);
        id
    };
    message::insert(&mut tx, &copy).await?;
    if let Some(mime) = &copy.mime_message_id {
        message::record_identifier(
            &mut tx,
            workspace,
            mime,
            message::IdentifierKind::Minted,
            Some((copy.id, copy.occurred_at)),
            Some(thread_id),
        )
        .await?;
    }
    thread::apply_message(
        &mut tx,
        workspace,
        thread_id,
        thread::MessageEffect {
            occurred_at: copy.occurred_at,
            inbound: false,
            unread: false,
            has_attachments: copy.has_attachments,
            auto_reply: false,
            needs_you: false,
        },
    )
    .await?;
    thread::upsert_participant(
        &mut tx,
        workspace,
        thread_id,
        &copy.from_email,
        None,
        "mailbox",
        copy.occurred_at,
    )
    .await?;
    for address in &copy.to_emails {
        thread::upsert_participant(
            &mut tx,
            workspace,
            thread_id,
            address,
            None,
            "lead",
            copy.occurred_at,
        )
        .await?;
    }
    thread::refresh_participants(&mut tx, workspace, thread_id).await?;
    tx.commit().await.map_err(DbError::from)
}
