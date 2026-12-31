//! Appending to `message_event` from the send path.
//!
//! `message_event` is the partitioned, append-only log the analytics rollup and
//! the protection rules are both computed from, and it is the reason there is
//! only one bounce rate in this product. [`repo::analytics`](super::analytics)
//! reads it; this module writes the outcome of a transmission to it.
//!
//! # Why a send that was refused still writes `sent`
//!
//! `sent` is the **attempt** event — `Measures::attempted` counts it, and
//! `analytics::measure_rule_window` uses it as the denominator of every bounce
//! and complaint rate. A transmission that reached the socket was attempted
//! whatever the server then said, so the attempt is recorded for all three
//! outcomes and the failure, if there was one, is recorded as its own event.
//!
//! Leaving the attempt out for refused sends would make the denominator "sends
//! that did not bounce", and a bounce rate over that denominator climbs towards
//! 100% exactly when it matters least. Worse, when *nothing* writes `sent` the
//! window's sample is zero, the Wilson lower bound has no sample to work with
//! and the auto-pause can never fire — which is the state this module exists to
//! end.
//!
//! # Two facts, two rows
//!
//! An in-band refusal produces `sent` *and* `bounced` at the same instant. That
//! is not double counting: they land in different measures, and it is the same
//! pair of rows a DSN bounce writes a day apart.
//!
//! The `bounced` row carries no class of its own. The rollup joins it to the
//! `bounce` row on `scheduled_send_id` and takes the class from there, so the
//! authoritative classification lives in exactly one place.
//!
//! # `deferred` is a third fact, and it is not a bounce
//!
//! A `4.x.x` reply is the receiver saying *"not now"*. It is neither an
//! acceptance nor a refusal of the recipient, and
//! [`repo::analytics`](super::analytics) gives it its own two measures —
//! `Measures::deferred`, and `Measures::throttle` when `meta.failure_class` is
//! `throttle`. `RuleWindow::deferred` is the numerator of the `deferral_rate`
//! and `throttle_rate` protection rules.
//!
//! A soft bounce therefore produces three rows for one transmission — `sent`,
//! `deferred` and `bounced` — and that is still not double counting, because
//! `deferred` is counted in `deferred`/`throttle`, `bounced` in the bounce
//! taxonomy, and `sent` in `attempted`. No rate has the same event on both
//! sides of its division bar.
//!
//! A `deferred` row carries no class of its own either. What it carries in
//! `meta` is `failure_class` — `tp_domain::smtp::classify::Classification`'s own
//! machine name for the reply, which is `throttle` exactly when the classifier
//! said throttle. Nothing here decides that; it is copied.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use sqlx::types::JsonValue;
use tp_domain::ids::{CampaignId, LeadId, MailboxId, ScheduledSendId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// The event kinds the send path may append.
///
/// An enum and not a `&str`: `message_event.kind` has a check constraint, and a
/// caller that could pass any string could pass one that fails it after the
/// message has already gone out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendEventKind {
    /// A transmission was handed to a transport. The denominator.
    Sent,
    /// A recipient failure was recorded for it. The class is on the `bounce`
    /// row this correlates to.
    Bounced,
    /// The receiver answered `4.x.x`: it took neither the message nor a
    /// position on the recipient. The numerator of `deferral_rate` and, when
    /// `meta.failure_class` is `throttle`, of `throttle_rate`.
    Deferred,
}

impl SendEventKind {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Bounced => "bounced",
            Self::Deferred => "deferred",
        }
    }
}

/// The attribution one event carries.
///
/// Every field is denormalised onto the row on purpose: the rollup groups by
/// them, and a join to a campaign that was later deleted would drop the history
/// of what it did.
#[derive(Debug, Clone, Copy)]
pub struct SendEvent {
    /// Which kind.
    pub kind: SendEventKind,
    /// The send.
    pub scheduled_send_id: ScheduledSendId,
    /// The attempt, so an event can be read back against its transcript.
    pub send_attempt_id: Option<Uuid>,
    /// The campaign.
    pub campaign_id: Option<CampaignId>,
    /// The step.
    pub step_index: Option<i32>,
    /// The variant.
    pub variant_id: Option<Uuid>,
    /// The sending mailbox.
    pub mailbox_id: MailboxId,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// The one insert this module makes, named so it can be checked.
///
/// `query!` is banned in this workspace, so nothing in the compiler knows these
/// twelve identifiers are columns of `message_event`. A rename in
/// `0122_engagement.sql` would surface as a runtime error on the send path and
/// nowhere earlier. The statement is a constant so
/// `tests/sent_event_schema.rs` can read the migration and this string in the
/// same test and refuse to let them drift.
///
/// Every column not named here is either nullable or has a default in 0122
/// (`message_id`, `thread_id`, `classified_as`, `bot_reason`, `link_index`,
/// `tracked_link_id`, `ip_prefix`, `user_agent_sha256`, `token_key_id`,
/// `token_expired`, `provider_bucket`), so the omission is deliberate rather
/// than an oversight: the send path does not know a bot classification or a
/// provider bucket at handoff and must not invent one.
pub const SQL_INSERT_EVENT: &str = "insert into message_event \
     (id, workspace_id, occurred_at, kind, scheduled_send_id, send_attempt_id, \
      campaign_id, step_index, variant_id, mailbox_id, lead_id, meta) \
 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)";

/// Append one send-path event.
///
/// `meta` is stored as given. The rollup reads `meta->>'failure_class'` and
/// nothing else from it, and an event whose meta omits that key still counts in
/// its own kind — under-counting a sub-class is recoverable, inventing one is
/// not.
///
/// # Partitioning
///
/// `message_event` is range-partitioned by month on `occurred_at` with **no
/// default partition** (`0123_messaging_partitions.sql`, `create_behind = 1`,
/// `create_ahead = 3`). An `occurred_at` outside that runway has nowhere to
/// land and Postgres refuses the row. Callers pass the injected clock's
/// "now", which is always inside it; a caller that ever back-dates an event
/// further than one month must extend the runway first.
pub async fn record(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event: &SendEvent,
    meta: JsonValue,
) -> Result<(), DbError> {
    sqlx::query(SQL_INSERT_EVENT)
        .bind(Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(event.occurred_at)
        .bind(event.kind.as_str())
        .bind(event.scheduled_send_id.as_uuid())
        .bind(event.send_attempt_id)
        .bind(event.campaign_id.map(|id| id.as_uuid()))
        .bind(event.step_index)
        .bind(event.variant_id)
        .bind(event.mailbox_id.as_uuid())
        .bind(event.lead_id.map(|id| id.as_uuid()))
        .bind(meta)
        .execute(&mut *conn)
        .await?;
    match event.kind {
        // A transmission attempt is counted even if the server rejected it.
        SendEventKind::Sent => Ok(()),
        SendEventKind::Bounced => publish(conn, workspace, event, "email_bounced").await,
        SendEventKind::Deferred => publish(conn, workspace, event, "email_deferred").await,
    }
}

pub async fn record_accepted(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event: &SendEvent,
) -> Result<(), DbError> {
    record(conn, workspace, event, serde_json::json!({})).await?;
    publish(conn, workspace, event, "email_sent").await
}

async fn publish(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event: &SendEvent,
    kind: &str,
) -> Result<(), DbError> {
    let mut change = super::event::NewEvent::system(
        workspace,
        event.occurred_at,
        kind,
        "scheduled_send",
        event.scheduled_send_id.as_uuid(),
        serde_json::json!({
            "scheduled_send_id": event.scheduled_send_id,
            "mailbox_id": event.mailbox_id,
            "campaign_id": event.campaign_id,
            "lead_id": event.lead_id,
            "step_index": event.step_index,
            "variant_id": event.variant_id,
        }),
    );
    change.mailbox_id = Some(event.mailbox_id);
    change.lead_id = event.lead_id;
    change.campaign_id = event.campaign_id;
    change.publish(conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kinds_match_the_check_constraint_in_0122() {
        assert_eq!(SendEventKind::Sent.as_str(), "sent");
        assert_eq!(SendEventKind::Bounced.as_str(), "bounced");
        assert_eq!(SendEventKind::Deferred.as_str(), "deferred");
    }

    /// The rollup's `deferred` and `throttle` filters read this spelling, and
    /// `query!` is banned so nothing in the compiler connects the two. A typo
    /// here is a kind the check constraint refuses at insert time, on the send
    /// path, right after a receiver said "try again later".
    #[test]
    fn the_kinds_are_distinct_so_one_cannot_be_counted_as_another() {
        let kinds = [
            SendEventKind::Sent,
            SendEventKind::Bounced,
            SendEventKind::Deferred,
        ];
        for (index, one) in kinds.iter().enumerate() {
            for other in kinds.iter().skip(index + 1) {
                assert_ne!(
                    one.as_str(),
                    other.as_str(),
                    "{one:?} and {other:?} store the same string; one measure would absorb the other"
                );
            }
        }
    }
}
