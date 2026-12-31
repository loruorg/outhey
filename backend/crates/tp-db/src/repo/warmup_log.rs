//! The warmup **evidence** log: individual `warmup_message` rows, and the
//! `warmup_pairing` decisions that produced them.
//!
//! Separate from [`crate::repo::warmup`], which owns the write path and the
//! daily rollup, because these two queries have one job the write path does not:
//! they are what an operator reads when they do not believe the rollup. A
//! placement ratio is only as trustworthy as the rows it was counted from, so
//! the rows are readable.
//!
//! # `warmup_message` is partitioned, and every query here says so
//!
//! `warmup_message` is `RANGE`-partitioned monthly on `sent_at`
//! (design-schema §12), with thirteen months retained. Two consequences shape
//! every function below:
//!
//! 1. **`sent_at` is always bounded from below.** A log query with no lower
//!    bound touches every partition, including the default one. [`messages`]
//!    therefore takes a `since` and binds it as a plain predicate on the
//!    partition key so the planner can prune.
//! 2. **The keyset carries the partition key.** The primary key is
//!    `(id, sent_at)`, not `id` alone — an id on its own does not identify a
//!    row and cannot be looked up without a full scan across partitions. The
//!    cursor anchor is `(sent_at, id)`, which is both the sort and the pruning
//!    predicate, and it matches `warmup_message_sender_idx` and
//!    `warmup_message_recipient_idx`.
//!
//! # What is deliberately not selected
//!
//! No subject, no body, no MIME. `warmup_message` stores template *keys*, not
//! rendered content, and this module does not join anything that would
//! reconstitute it. A warmup log is evidence that mail moved and where it
//! landed; it is not a mail reader.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{MailboxId, WarmupPoolId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;
use crate::repo::warmup::{WarmupMessageId, WarmupPairingId};

// ── messages ────────────────────────────────────────────────────────────────

/// One row of the warmup message log.
///
/// Every field here was **observed**: `placement` is the folder the receiving
/// side actually found the message in over its own IMAP or API connection, and
/// `authentication_results` is the receiver's verdict, not ours.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    /// Primary key, jointly with [`Self::sent_at`].
    pub id: WarmupMessageId,
    /// **The partition key.** Half the primary key, and half the cursor.
    pub sent_at: DateTime<Utc>,
    /// The pool this went through.
    pub pool_id: WarmupPoolId,
    /// The pairing decision that scheduled it, when one is still on file.
    pub pairing_id: Option<WarmupPairingId>,
    /// The sending workspace.
    pub workspace_id: WorkspaceId,
    /// The receiving workspace. Differs from [`Self::workspace_id`] only inside
    /// an instance-scoped pool.
    pub recipient_workspace_id: WorkspaceId,
    /// Who sent.
    pub sender_mailbox_id: MailboxId,
    /// Who received.
    pub recipient_mailbox_id: MailboxId,
    /// The simulated thread's root; this row's own id for a first message.
    pub thread_root_id: WarmupMessageId,
    /// 1 for a first message, up to 8 for a deep reply chain.
    pub depth: i16,
    /// Our own `Message-ID`. The receiving side finds the message by this.
    pub message_id: String,
    /// The filter tag in force when it was sent, so a rotated tag still
    /// explains an older row.
    pub filter_tag: String,
    /// Which subject template was used. A key, never the rendered subject.
    pub subject_template_key: Option<String>,
    /// Whether the mailbox's tracking host rode along.
    pub carries_tracking_domain: bool,
    /// `sent` | `failed` | `skipped`.
    pub send_status: String,
    /// `pending` | `inbox` | `spam` | `promotions` | `updates` | `social` |
    /// `other_folder` | `undelivered`. **`pending` means not yet measured** —
    /// it is not a placement, and it is not a failure.
    pub placement: String,
    /// When placement was established. `NULL` exactly while `placement` is
    /// `pending`; the schema enforces the pairing.
    pub placement_at: Option<DateTime<Utc>>,
    /// The folder name as the receiving provider spelled it.
    pub placement_folder: Option<String>,
    /// How many times the receiving side has looked for it.
    pub probe_attempts: i16,
    /// Whether it was moved out of spam and marked not-spam.
    pub rescued: bool,
    /// When.
    pub rescued_at: Option<DateTime<Utc>>,
    /// When read emulation marked it read.
    pub marked_read_at: Option<DateTime<Utc>>,
    /// When it was starred/flagged.
    pub marked_important_at: Option<DateTime<Utc>>,
    /// When the pool replied to it.
    pub replied_at: Option<DateTime<Utc>>,
    /// The receiver's own `Authentication-Results`. A real external verdict
    /// whenever sender and recipient sit on different providers.
    pub authentication_results: Option<String>,
}

/// Which side of the traffic the mailbox in the path was on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Mail this mailbox sent into the pool. The rows that carry a placement.
    Sent,
    /// Mail this mailbox received from the pool.
    Received,
}

impl Direction {
    /// Parse the query-parameter spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sent" => Some(Self::Sent),
            "received" => Some(Self::Received),
            _ => None,
        }
    }

    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
        }
    }
}

/// What to narrow the message log to.
#[derive(Debug, Clone)]
pub struct MessageFilter {
    /// **Required.** The lower bound on `sent_at`, which is the partition key.
    /// Without it the query reads every retained partition.
    pub since: DateTime<Utc>,
    /// One exact placement, or every placement.
    pub placement: Option<String>,
    /// One side, or both.
    pub direction: Option<Direction>,
}

/// The column list, written once so the two ordering variants cannot drift.
macro_rules! message_columns {
    () => {
        "id, sent_at, pool_id, pairing_id, workspace_id, recipient_workspace_id, \
         sender_mailbox_id, recipient_mailbox_id, thread_root_id, depth, message_id, \
         filter_tag, subject_template_key, carries_tracking_domain, send_status, \
         placement, placement_at, placement_folder, probe_attempts, rescued, rescued_at, \
         marked_read_at, marked_important_at, replied_at, authentication_results"
    };
}

/// The body of the message-log query, parameterised only by direction.
///
/// `$6` is the direction. `is distinct from` gives all three cases from one
/// predicate: `null` admits both sides, `'sent'` admits only the sender branch,
/// `'received'` only the recipient branch.
macro_rules! message_predicate {
    () => {
        " from warmup_message \
          where sent_at >= $3 \
            and ( ($6::text is distinct from 'received' \
                     and sender_mailbox_id = $2 and workspace_id = $1) \
               or ($6::text is distinct from 'sent' \
                     and recipient_mailbox_id = $2 and recipient_workspace_id = $1) ) \
            and ($7::text is null or placement = $7) "
    };
}

/// A page of the warmup message log for one mailbox.
///
/// `after` is the `(sent_at, id)` anchor — **the partition key is part of the
/// keyset**, not merely part of the sort. `descending` picks the direction; the
/// comparison flips with it so the anchor stays on the correct side of the
/// walk.
///
/// Both workspace predicates are present because a warmup send has two
/// workspaces: inside an instance-scoped pool the operator is the recipient of
/// mail their workspace did not send, and `warmup_message`'s read policy admits
/// either side.
pub async fn messages(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    filter: &MessageFilter,
    after: Option<(DateTime<Utc>, Uuid)>,
    descending: bool,
    limit: i64,
) -> Result<Vec<MessageRow>, DbError> {
    const DESC: &str = concat!(
        "select ",
        message_columns!(),
        message_predicate!(),
        "and ($4::timestamptz is null or (sent_at, id) < ($4, $5)) \
         order by sent_at desc, id desc limit $8"
    );
    const ASC: &str = concat!(
        "select ",
        message_columns!(),
        message_predicate!(),
        "and ($4::timestamptz is null or (sent_at, id) > ($4, $5)) \
         order by sent_at asc, id asc limit $8"
    );

    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    sqlx::query_as::<_, MessageRow>(if descending { DESC } else { ASC })
        .bind(workspace.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(filter.since)
        .bind(at)
        .bind(id)
        .bind(filter.direction.map(Direction::as_str))
        .bind(filter.placement.as_deref())
        .bind(limit)
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

// ── pairings ────────────────────────────────────────────────────────────────

/// One pairing decision: who was chosen to exchange with whom, on which day,
/// and how much of the plan actually went out.
///
/// `planned_count` against `sent_count` is the honest record of pool
/// degradation: when the pool cannot fill the ramp, the plan is smaller and the
/// difference is visible here rather than being made up elsewhere.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PairingRow {
    /// Primary key.
    pub id: WarmupPairingId,
    /// The pool the decision was made inside.
    pub pool_id: WarmupPoolId,
    /// The sender's workspace.
    pub workspace_id: WorkspaceId,
    /// The recipient's workspace. Differs only inside an instance pool.
    pub recipient_workspace_id: WorkspaceId,
    /// Who sends.
    pub sender_mailbox_id: MailboxId,
    /// Who receives.
    pub recipient_mailbox_id: MailboxId,
    /// The day this pairing is for. Half the keyset.
    pub paired_on: NaiveDate,
    /// How many messages the planner allotted this pairing.
    pub planned_count: i16,
    /// How many actually went out.
    pub sent_count: i16,
    /// The sender's ESP, when known.
    pub sender_esp: Option<String>,
    /// The recipient's ESP, when known.
    pub recipient_esp: Option<String>,
    /// The sender's sending domain.
    pub sender_domain: String,
    /// The recipient's sending domain. The schema refuses to let this equal
    /// the sender's: self-domain traffic teaches a provider nothing.
    pub recipient_domain: String,
    /// How many times these two had paired before this one.
    pub pair_count_to_date: i32,
    /// When the decision was recorded.
    pub created_at: DateTime<Utc>,
}

/// What to narrow the pairing log to.
#[derive(Debug, Clone)]
pub struct PairingFilter {
    /// Earliest day to return.
    pub since: NaiveDate,
    /// One side, or both.
    pub direction: Option<Direction>,
}

/// The pairing column list.
macro_rules! pairing_columns {
    () => {
        "id, pool_id, workspace_id, recipient_workspace_id, sender_mailbox_id, \
         recipient_mailbox_id, paired_on, planned_count, sent_count, sender_esp, \
         recipient_esp, sender_domain, recipient_domain, pair_count_to_date, created_at"
    };
}

/// The pairing predicate. `$5` is the direction, read as in [`messages`].
macro_rules! pairing_predicate {
    () => {
        " from warmup_pairing \
          where paired_on >= $3 \
            and ( ($5::text is distinct from 'received' \
                     and sender_mailbox_id = $2 and workspace_id = $1) \
               or ($5::text is distinct from 'sent' \
                     and recipient_mailbox_id = $2 and recipient_workspace_id = $1) ) "
    };
}

/// A page of pairing decisions for one mailbox.
///
/// Keyset on `(paired_on, id)`, matching `warmup_pairing_cooldown_idx` and
/// `warmup_pairing_recipient_idx`. `warmup_pairing` is **not** partitioned —
/// only `warmup_message` is — so `paired_on` here is a sort key and nothing
/// more.
pub async fn pairings(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    filter: &PairingFilter,
    after: Option<(NaiveDate, Uuid)>,
    descending: bool,
    limit: i64,
) -> Result<Vec<PairingRow>, DbError> {
    const DESC: &str = concat!(
        "select ",
        pairing_columns!(),
        pairing_predicate!(),
        "and ($6::date is null or (paired_on, id) < ($6, $7)) \
         order by paired_on desc, id desc limit $4"
    );
    const ASC: &str = concat!(
        "select ",
        pairing_columns!(),
        pairing_predicate!(),
        "and ($6::date is null or (paired_on, id) > ($6, $7)) \
         order by paired_on asc, id asc limit $4"
    );

    let (on, id) = after.map_or((None, None), |(on, id)| (Some(on), Some(id)));
    sqlx::query_as::<_, PairingRow>(if descending { DESC } else { ASC })
        .bind(workspace.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(filter.since)
        .bind(limit)
        .bind(filter.direction.map(Direction::as_str))
        .bind(on)
        .bind(id)
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn direction_round_trips_and_refuses_anything_else() {
        assert_eq!(Direction::parse("sent"), Some(Direction::Sent));
        assert_eq!(Direction::parse("received"), Some(Direction::Received));
        assert_eq!(Direction::parse("both"), None);
        assert_eq!(Direction::parse(""), None);
        assert_eq!(Direction::Sent.as_str(), "sent");
        assert_eq!(Direction::Received.as_str(), "received");
    }

    #[test]
    fn the_message_keyset_is_on_the_partition_key_not_on_the_id_alone() {
        // `warmup_message`'s primary key is (id, sent_at) and the table is
        // range-partitioned on sent_at. A cursor that carried only the id could
        // not be resolved without scanning every partition, so both orderings
        // must compare the pair.
        let desc = concat!(
            "select ",
            message_columns!(),
            message_predicate!(),
            "and ($4::timestamptz is null or (sent_at, id) < ($4, $5)) \
             order by sent_at desc, id desc limit $8"
        );
        assert!(desc.contains("(sent_at, id) < ($4, $5)"));
        assert!(
            desc.contains("sent_at >= $3"),
            "the partition key is bounded"
        );
        assert!(
            !desc.contains("offset"),
            "OFFSET is never used: it re-scans every skipped row"
        );
    }

    #[test]
    fn the_message_query_never_selects_content() {
        let columns = message_columns!();
        for forbidden in ["body", "subject,", "mime", "raw", "html"] {
            assert!(
                !columns.contains(forbidden),
                "the warmup log is evidence that mail moved, not a mail reader: `{forbidden}`"
            );
        }
        assert!(
            columns.contains("subject_template_key"),
            "keys, not content"
        );
    }

    #[test]
    fn both_workspace_sides_are_admitted() {
        // Inside an instance-scoped pool the operator receives mail their own
        // workspace did not send. Filtering on `workspace_id` alone would hide
        // exactly the half of the traffic that carries an external verdict.
        let predicate = message_predicate!();
        assert!(predicate.contains("workspace_id = $1"));
        assert!(predicate.contains("recipient_workspace_id = $1"));
    }
}
