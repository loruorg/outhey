//! Queries and row structs for the `bounce` aggregate.
//!
//! # One table, two arrival paths
//!
//! A bounce reaches this product two ways and both land here:
//!
//! * **In band** — the receiving server refused the recipient inside the
//!   sending conversation itself (`source = 'smtp_reply'`). Nothing has to be
//!   correlated: the worker that saw the refusal is holding the send, so the
//!   `send_attempt_id` is known by construction and
//!   `correlation_method = 'in_band'`.
//! * **Out of band** — a DSN or an ARF report arrives later at the return path
//!   and has to be matched back to a send by VERP, Message-ID or a recipient
//!   window.
//!
//! The row shape is identical because the *consequence* is identical, and
//! because every rate the protection registry computes reads this one table.
//! Two tables would mean two bounce rates, and the number on the dashboard
//! would stop matching the number the auto-pause rule sees.
//!
//! # This module does not decide anything
//!
//! The classification is `tp_domain::smtp::classify`'s, arrived at from the
//! codes and text the receiver actually sent. [`schema_class`] is a
//! *translation* from that vocabulary into the column vocabulary and nothing
//! else — it has no thresholds, no defaults and no fallbacks that invent a
//! class. A [`Classification`] this schema has no honest column value for
//! returns `None`, and the caller records no bounce.
//!
//! # The rows this module deliberately refuses to write
//!
//! [`Classification::Throttle`], [`Classification::AuthFailure`],
//! [`Classification::Protocol`] and [`Classification::Unknown`] are not
//! bounces:
//!
//! * a throttle is a capacity signal about *us*, and `Measures::throttle`
//!   already counts it separately;
//! * an authentication failure is our SPF/DKIM/DMARC problem, and suppressing
//!   the recipient for it would delete a lead over our own DNS;
//! * a protocol error is our bug;
//! * `Unknown` means nothing usable was present, and a bounce recorded from
//!   nothing usable is a guess.
//!
//! Each of those is still recorded in full on `send_attempt` and in the
//! verbatim `smtp_transcript`. What they do not do is move a bounce rate.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    BounceId, CampaignId, LeadId, MailboxId, ScheduledSendId, SuppressionEntryId, WorkspaceId,
};
use tp_domain::smtp::classify::{BlockScope, Classification, Verdict};
use uuid::Uuid;

use crate::error::DbError;

/// Which classifier produced a stored row, so a misclassification argument is a
/// lookup rather than an archaeology exercise.
///
/// Bumped when the decision tree in `tp_domain::smtp::classify` changes shape,
/// not when a pattern is added to one of its lists.
pub const CLASSIFIER_VERSION: &str = "tp-domain/smtp/classify@1";

/// `bounce.source` for a refusal the sending conversation itself carried.
pub const SOURCE_SMTP_REPLY: &str = "smtp_reply";

/// `bounce.correlation_method` when no correlation was performed because none
/// was needed. See `0183_bounce_in_band_vocabulary.sql`.
pub const CORRELATION_IN_BAND: &str = "in_band";

/// The column vocabulary for one classifier verdict.
///
/// Every field is derived from the [`Verdict`]; none is a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaClass {
    /// The `bounce_class` enum value.
    pub class: &'static str,
    /// `block_scope`, for the classes that carry one.
    pub block_scope: Option<&'static str>,
    /// True when the classifier fell through to the primary reply code with no
    /// confirming signal. The row is still acted on and still flagged.
    pub unconfirmed: bool,
    /// Which arm of the decision tree fired.
    pub classified_by: &'static str,
    /// Whether this outcome suppresses the recipient address.
    pub suppresses_recipient: bool,
    /// Whether the send should be retried later.
    pub retryable: bool,
}

/// Translate a classifier verdict into the `bounce` column vocabulary, or
/// `None` when this verdict is not a bounce.
///
/// The `class` mapping, stated once:
///
/// | [`Classification`] | `class` | `block_scope` |
/// | --- | --- | --- |
/// | `Hard`, `HardDomain` | `hard` | — |
/// | `HardUnconfirmed` | `hard`, `unconfirmed = true` | — |
/// | `Soft` | `soft` | — |
/// | `Block { Sender }` / `Block { Ip }` | `reputation` | `sender` / `ip` |
/// | `Block { Content }`, `Content` | `content` | `content` / — |
/// | `Block { Recipient }` | `policy` | `recipient` |
/// | everything else | *not a bounce* | |
///
/// `HardDomain` maps to `hard` and **not** to a domain-wide consequence here.
/// The class is what the rate counts; whether one refusal should suppress an
/// entire recipient domain is a separate decision with a much larger blast
/// radius, and it belongs to the path that can see more than one send.
#[must_use]
pub fn schema_class(verdict: &Verdict) -> Option<SchemaClass> {
    let classified_by = classifier_arm(verdict)?;
    let (class, block_scope) = match verdict.classification {
        Classification::Hard | Classification::HardDomain | Classification::HardUnconfirmed => {
            ("hard", None)
        }
        Classification::Soft => ("soft", None),
        Classification::Block {
            scope: BlockScope::Sender,
        } => ("reputation", Some("sender")),
        Classification::Block {
            scope: BlockScope::Ip,
        } => ("reputation", Some("ip")),
        Classification::Block {
            scope: BlockScope::Content,
        } => ("content", Some("content")),
        Classification::Block {
            scope: BlockScope::Recipient,
        } => ("policy", Some("recipient")),
        Classification::Content => ("content", None),
        // Not bounces. See the module header for why each one is refused
        // rather than stored under a near-enough class.
        #[allow(
            clippy::match_same_arms,
            reason = "these four are named rather than folded into the `_` arm \
                      because they were each considered and refused on purpose; \
                      the wildcard below means only `nobody has decided yet`. \
                      Collapsing them would erase that distinction, and the next \
                      person to widen this mapping needs to see it."
        )]
        Classification::Throttle
        | Classification::AuthFailure
        | Classification::Protocol
        | Classification::Unknown => return None,
        // `Classification` is `#[non_exhaustive]`: a variant added upstream is
        // not a bounce until somebody here decides what it means.
        _ => return None,
    };

    Some(SchemaClass {
        class,
        block_scope,
        unconfirmed: verdict.classification == Classification::HardUnconfirmed,
        classified_by,
        suppresses_recipient: verdict.classification.suppresses_recipient(),
        retryable: verdict.classification.is_retryable(),
    })
}

/// Which arm of `tp_domain::smtp::classify::classify` produced this verdict.
///
/// `Verdict::reason` is that function's own record of the rule that fired, and
/// its three prefixes — `enhanced `, `basic ` and `text: ` — are stable parts
/// of the classifier's contract with this column. Within the text arms the
/// classification identifies the pattern list uniquely, except that `Soft` is
/// reachable from both the greylist list and the mailbox-full list; the
/// classifier marks the greylist one in its reason, which is why that suffix is
/// matched here.
///
/// Returns `None` for a verdict this schema has no arm for, which is the same
/// answer [`schema_class`] gives it.
fn classifier_arm(verdict: &Verdict) -> Option<&'static str> {
    if verdict.reason.starts_with("enhanced ") {
        return Some("enhanced_code");
    }
    if verdict.reason.starts_with("basic ") {
        return Some("basic_code");
    }
    if !verdict.reason.starts_with("text: ") {
        return None;
    }
    Some(match verdict.classification {
        Classification::Block {
            scope: BlockScope::Sender,
        } => "sender_block_pattern",
        Classification::Throttle => "rate_limit_pattern",
        Classification::AuthFailure => "auth_pattern",
        Classification::Hard | Classification::HardDomain => "unknown_user_pattern",
        Classification::Soft if verdict.reason.ends_with("(greylisting)") => "greylist_pattern",
        Classification::Soft => "mailbox_full_pattern",
        Classification::Content => "size_pattern",
        _ => return None,
    })
}

/// Everything one bounce row carries that the caller has to supply.
///
/// A struct rather than twenty arguments: every field here is evidence, and a
/// positional call site is how one of them silently becomes another.
#[derive(Debug, Clone)]
pub struct NewBounce<'a> {
    /// The send this refusal was for. The rollup correlates a `bounced`
    /// `message_event` to a bounce row through this column, so a row without it
    /// counts as `unknown` and moves no rate.
    pub scheduled_send_id: ScheduledSendId,
    /// The attempt. Half of the idempotency key.
    pub send_attempt_id: Uuid,
    /// The campaign, for the campaign-scoped protection rule.
    pub campaign_id: Option<CampaignId>,
    /// The lead, when the refused address is unambiguously one lead's.
    pub lead_id: Option<LeadId>,
    /// The sending mailbox. Not null: an unmatched bounce is still recorded
    /// against the mailbox that received it.
    pub mailbox_id: MailboxId,
    /// The address the receiver refused, as we sent it.
    pub recipient_email: &'a str,
    /// How this bounce reached us. See [`SOURCE_SMTP_REPLY`].
    pub source: &'a str,
    /// RFC 3464 action, for a DSN. `None` in band: there is no DSN.
    pub dsn_action: Option<&'a str>,
    /// The translated verdict.
    pub schema: SchemaClass,
    /// The primary reply code. The column check is `between 400 and 599`, so
    /// anything outside that is dropped rather than rejected by the database.
    pub smtp_code: Option<i32>,
    /// The RFC 3463 enhanced status, formatted `class.subject.detail`.
    pub enhanced_code: Option<&'a str>,
    /// The receiver's own words, verbatim. The whole conversation is in
    /// `smtp_transcript` under the same `send_attempt_id`.
    pub diagnostic_text: Option<&'a str>,
    /// The MTA that reported the failure to us — for an in-band refusal, the
    /// submission endpoint we were talking to.
    pub reporting_mta: Option<&'a str>,
    /// How this row was matched to the send.
    pub correlation_method: &'a str,
    /// When the receiver said it.
    pub occurred_at: DateTime<Utc>,
}

/// What [`record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// The row.
    pub id: BounceId,
    /// False when this exact bounce was already stored — a redelivered DSN, or
    /// a job that ran twice. The consequence has already been applied and must
    /// not be applied again.
    pub first_time: bool,
}

/// Insert one bounce, idempotently.
///
/// `bounce_dedupe_uidx` is `(send_attempt_id, recipient_sha256, source)`, so a
/// second report of the same refusal for the same attempt returns the first
/// row's id with `first_time = false` rather than a second row. Counting one
/// mailbox's refusal twice would move a protection rule on evidence that does
/// not exist.
pub async fn record(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    new: &NewBounce<'_>,
) -> Result<Recorded, DbError> {
    let normalised = new.recipient_email.trim().to_lowercase();
    let digest = recipient_digest(&normalised);
    let domain = recipient_domain(&normalised);
    // The column check is `between 400 and 599`. A code outside it is not an
    // SMTP failure reply, and letting the database refuse the whole row would
    // lose the bounce over a field that is only evidence.
    let smtp_code = new.smtp_code.filter(|code| (400..=599).contains(code));
    let id = BounceId::new();

    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "insert into bounce \
             (id, workspace_id, scheduled_send_id, send_attempt_id, campaign_id, lead_id, \
              mailbox_id, recipient_email, recipient_domain, recipient_sha256, source, \
              dsn_action, class, unconfirmed, block_scope, smtp_code, enhanced_code, \
              diagnostic_text, reporting_mta, classified_by, classifier_version, \
              correlation_method, correlation_confidence, occurred_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::bounce_class,$14,$15,$16,$17,$18, \
                 $19,$20,$21,$22,'high',$23) \
         on conflict (send_attempt_id, recipient_sha256, source) \
             where send_attempt_id is not null do nothing \
         returning id",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(new.scheduled_send_id.as_uuid())
    .bind(new.send_attempt_id)
    .bind(new.campaign_id.map(|id| id.as_uuid()))
    .bind(new.lead_id.map(|id| id.as_uuid()))
    .bind(new.mailbox_id.as_uuid())
    .bind(&normalised)
    .bind(&domain)
    .bind(digest.as_slice())
    .bind(new.source)
    .bind(new.dsn_action)
    .bind(new.schema.class)
    .bind(new.schema.unconfirmed)
    .bind(new.schema.block_scope)
    .bind(smtp_code)
    .bind(new.enhanced_code)
    .bind(new.diagnostic_text)
    .bind(new.reporting_mta)
    .bind(new.schema.classified_by)
    .bind(CLASSIFIER_VERSION)
    .bind(new.correlation_method)
    .bind(new.occurred_at)
    .fetch_optional(&mut *conn)
    .await?;

    if let Some((stored,)) = inserted {
        return Ok(Recorded {
            id: BounceId::from_uuid(stored),
            first_time: true,
        });
    }

    let existing: Option<(Uuid,)> = sqlx::query_as(
        "select id from bounce \
          where workspace_id = $1 and send_attempt_id = $2 and recipient_sha256 = $3 \
            and source = $4",
    )
    .bind(workspace.as_uuid())
    .bind(new.send_attempt_id)
    .bind(digest.as_slice())
    .bind(new.source)
    .fetch_optional(conn)
    .await?;

    existing
        .map(|(stored,)| Recorded {
            id: BounceId::from_uuid(stored),
            first_time: false,
        })
        .ok_or(DbError::NotFound { entity: "bounce" })
}

/// Link a bounce to the suppression entry it caused.
///
/// Separate from [`record`] because the entry does not exist yet when the
/// bounce is written, and because a suppression that failed to be written must
/// leave `suppressed = false` rather than a row that claims a consequence which
/// was never applied.
pub async fn mark_suppressed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: BounceId,
    entry: SuppressionEntryId,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update bounce set suppressed = true, suppression_entry_id = $3 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(entry.as_uuid())
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// `sha256` of the normalised address — the column that survives lead erasure.
#[must_use]
pub fn recipient_digest(normalised: &str) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(normalised.as_bytes()).into()
}

/// The part after the last `@`, lowercased.
///
/// `recipient_domain` is `not null` and is the key of
/// `bounce_domain_rate_idx`, so an address with no `@` — which the envelope
/// builder would already have refused — stores the whole string rather than
/// losing the row.
#[must_use]
pub fn recipient_domain(normalised: &str) -> String {
    normalised
        .rsplit_once('@')
        .map_or_else(|| normalised.to_owned(), |(_, domain)| domain.to_owned())
}

#[cfg(test)]
mod tests {
    use tp_domain::smtp::classify::{Stage, classify};
    use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};

    use super::*;

    fn verdict_for(code: u16, text: &str) -> Verdict {
        classify(
            ReplyCode::new(code),
            EnhancedStatus::find_in(text),
            text,
            Stage::RcptTo,
        )
    }

    #[test]
    fn an_enhanced_hard_code_is_a_hard_bounce_that_suppresses() {
        let schema = schema_class(&verdict_for(550, "5.1.1 <a@b.test> user unknown"))
            .expect("5.1.1 is a bounce");
        assert_eq!(schema.class, "hard");
        assert_eq!(schema.classified_by, "enhanced_code");
        assert!(schema.suppresses_recipient);
        assert!(!schema.unconfirmed);
        assert!(!schema.retryable);
    }

    #[test]
    fn a_mailbox_full_code_is_soft_and_never_suppresses() {
        let schema =
            schema_class(&verdict_for(452, "4.2.2 over quota")).expect("4.2.2 is a bounce");
        assert_eq!(schema.class, "soft");
        assert!(
            !schema.suppresses_recipient,
            "a full mailbox is not a dead one"
        );
        assert!(schema.retryable);
    }

    #[test]
    fn an_unrecognised_permanent_code_is_hard_but_flagged_unconfirmed() {
        let schema =
            schema_class(&verdict_for(550, "denied")).expect("a 5xx at RCPT TO is a bounce");
        assert_eq!(schema.class, "hard");
        assert_eq!(schema.classified_by, "basic_code");
        assert!(schema.unconfirmed, "nothing corroborated the code");
        assert!(schema.suppresses_recipient);
    }

    #[test]
    fn a_throttle_and_an_auth_failure_are_not_bounces() {
        assert!(
            schema_class(&verdict_for(451, "4.7.28 unusual rate of mail")).is_none(),
            "a rate limit is a capacity signal about us"
        );
        assert!(
            schema_class(&verdict_for(550, "5.7.23 SPF validation failed")).is_none(),
            "our own SPF must never suppress a prospect"
        );
    }

    #[test]
    fn a_sender_block_is_a_reputation_row_that_leaves_the_lead_alone() {
        let schema = schema_class(&verdict_for(
            554,
            "very low reputation of the sending ip address",
        ))
        .expect("a sender block is recorded");
        assert_eq!(schema.class, "reputation");
        assert_eq!(schema.block_scope, Some("sender"));
        assert_eq!(schema.classified_by, "sender_block_pattern");
        assert!(!schema.suppresses_recipient);
    }

    #[test]
    fn every_text_arm_this_module_records_has_a_column_value_for_its_rule() {
        // The three arms `0182` added. Each must resolve to its own name and
        // not fall back to a rule that did not decide it.
        let greylisted = verdict_for(450, "greylisted, please try again later");
        assert_eq!(
            schema_class(&greylisted).map(|s| s.classified_by),
            Some("greylist_pattern")
        );
        let full = verdict_for(452, "mailbox is full");
        assert_eq!(
            schema_class(&full).map(|s| s.classified_by),
            Some("mailbox_full_pattern")
        );
        let big = verdict_for(552, "message file too big");
        assert_eq!(
            schema_class(&big).map(|s| s.classified_by),
            Some("size_pattern")
        );
    }

    #[test]
    fn the_domain_is_the_part_after_the_last_at() {
        assert_eq!(recipient_domain("dana@example.com"), "example.com");
        assert_eq!(recipient_domain("weird@host@example.com"), "example.com");
        assert_eq!(recipient_domain("nodomain"), "nodomain");
    }
}
