//! Erasure that reaches the event log, with its certificate.
//!
//! # The tension this module exists to resolve
//!
//! An erasure must be **provable** and it must **not retain the person**. Those
//! two requirements pull in opposite directions, and every shortcut collapses
//! one into the other: a certificate naming the address is a register of
//! everyone who ever asked to be forgotten; an erasure with no record at all is
//! indistinguishable from never having done it.
//!
//! The resolution, stated as the four decisions it actually consists of:
//!
//! 1. **The subject is a digest, everywhere.** `sha256(normalised address)` is
//!    already on `lead.email_sha256`, `suppression_entry.value_sha256` and
//!    `lead_tombstone.email_sha256`. The certificate uses the same digest.
//!    "Did you erase me?" is answered by hashing the address the asker supplies;
//!    nobody can go the other way, and the table cannot be enumerated.
//! 2. **The proof is counts and table names.** `erasure_certificate.coverage`
//!    is `[{table, rows_deleted, rows_anonymized}]`, and a jsonb CHECK forbids
//!    any other key, so the schema — not a code review — stops the erased
//!    content from being smuggled into the record of its own deletion.
//! 3. **The audit log is redacted, not deleted.** `audit_log_entry` is a hash
//!    chain. Deleting a row would break it and destroy the tamper-evidence of
//!    every row after it. So erasure sets `app.erasure = on` and clears
//!    `actor_label`, `target_label`, `before_state`, `after_state`, `ip` and
//!    `user_agent` — the six columns the `tp_audit_log_guard` trigger permits —
//!    leaving `payload_sha256`, `prev_hash` and `hash` intact. The chain still
//!    verifies, the content is gone, and `redacted_at` says that happened.
//!    That mechanism was designed into `0011_audit_log.sql`; this is the code
//!    that finally uses it.
//! 4. **The event log keeps the fact, loses the payload.** `event.data` is
//!    rewritten to a redaction stub and `event.redacted_at` is set. "A reply was
//!    received on 3 March" survives; who replied does not.
//!
//! # Order matters, and it is not the obvious one
//!
//! Suppression is written **first**, before a single row is erased. A worker
//! that dies halfway then leaves a person who is protected but not yet fully
//! erased — recoverable, and safe. The other order leaves a person who is
//! erased but no longer suppressed, and the next CSV import silently makes them
//! contactable again. That is the failure this module is most concerned with,
//! and the ordering is the whole defence.
//!
//! # What deliberately survives
//!
//! * The **hash-only suppression entry**. It is the one retention that protects
//!   the data subject rather than the operator, and the certificate says so.
//! * The **tombstone**, so a re-import cannot resurrect the lead silently.
//! * **Aggregate counters** (`fact_daily` and friends). They carry no lead
//!   grain — no address, no name, no id — and erasing them would silently
//!   restate historical deliverability numbers, which is a different kind of
//!   dishonesty (design-schema.md §7.5 rule 1).

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{PgConnection, Row as _};
use tp_db::crypto::master::{KeyVersion, Keyring};
use tp_db::repo::event::{ActorKind, Appended, NewEvent};
use tp_db::repo::lead::normalize_email;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{EventId, JobId, UserId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};

/// The `job.kind` for an erasure request.
pub const ERASE_KIND: &str = "gdpr.erase";

/// The HKDF label for the certificate signing key.
pub const CERTIFICATE_KEY_LABEL: &[u8] = b"outhey/erasure-certificate/v1";

/// The address written where an erased sender or recipient used to be.
///
/// `.invalid` is reserved by RFC 2606 and can never resolve, so a bug that
/// tried to send to it fails closed. A `NULL` was not available:
/// `message.from_email` is `NOT NULL`, and dropping the message row entirely
/// would take the delivery counters with it.
pub const ERASED_ADDRESS: &str = "erased@erased.invalid";

/// What `gdpr.erase` was asked to do.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasePayload {
    /// The data subject's address. Normalised here, never trusted as supplied.
    pub email: String,
    /// Free-form note from the operator, recorded on the audit entry — never on
    /// the certificate, which carries no free text about the subject.
    #[serde(default)]
    pub note: Option<String>,
    /// The user who requested it.
    #[serde(default)]
    pub requested_by_user_id: Option<UserId>,
    /// When the request came in, for the certificate's `requested_at`.
    #[serde(default)]
    pub requested_at: Option<DateTime<Utc>>,
}

/// One line of the certificate's coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// The physical table.
    pub table: String,
    /// Rows removed outright.
    pub rows_deleted: i64,
    /// Rows kept, with their personal fields cleared.
    pub rows_anonymized: i64,
}

/// The certificate, as the API renders it and as the row stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    /// Which tables were touched, and how much.
    pub tables_touched: Vec<Coverage>,
    /// Total rows removed.
    pub rows_deleted: i64,
    /// Total rows kept-but-cleared.
    pub rows_anonymized: i64,
    /// Whether a hash-only suppression entry survives, so the subject cannot be
    /// re-imported into contact.
    pub suppression_hash_retained: bool,
    /// When it finished.
    pub completed_at: DateTime<Utc>,
    /// Hex HMAC over the canonical body.
    pub signature: String,
    /// Which master key version signed it.
    pub signature_version: u32,
}

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum EraseError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The address is not an address, so there is nothing to hash and nothing
    /// to suppress. Refused rather than guessed at.
    #[error("`{value}` is not a valid address: {detail}")]
    InvalidAddress {
        /// What was supplied.
        value: String,
        /// Why it was refused.
        detail: String,
    },
    /// No signing key, so the certificate could not be signed.
    #[error(
        "this process has no encryption key loaded, so an erasure certificate cannot be \
         signed; set TP_ENCRYPTION_KEY"
    )]
    NoKeyring,
}

/// The `gdpr.erase` handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct GdprEraseHandler;

#[async_trait]
impl JobHandler for GdprEraseHandler {
    fn kind(&self) -> &'static str {
        ERASE_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let Some(workspace) = job.workspace_id else {
            return Err(JobError::permanent(
                "workspace_required",
                "an erasure is scoped to one workspace's controller obligations",
            ));
        };
        let payload: ErasePayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;

        let certificate = erase(ctx, workspace, job.id, &payload)
            .await
            .map_err(to_job_error)?;
        tracing::info!(
            %workspace,
            deleted = certificate.rows_deleted,
            anonymized = certificate.rows_anonymized,
            // Deliberately no address, and no hash either: a log line is the
            // one place this pipeline has no control over the retention of.
            "erasure completed"
        );
        Ok(())
    }

    fn max_runtime(&self) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_mins(15))
    }

    fn on_lease_expiry(&self) -> crate::jobs::registry::LeaseExpiry {
        // Requeue, not quarantine. Erasure is idempotent by construction — every
        // statement is "set this to erased where it is not already" — and a
        // half-finished erasure sitting in a review queue is a controller
        // obligation quietly not being met.
        crate::jobs::registry::LeaseExpiry::Requeue
    }
}

/// What the `data_erased` proof event says acted — the **inverse** of the
/// fabrication the rest of this pass fixes.
///
/// The event was built with `actor_kind: ActorKind::System` and
/// `actor_user_id: requested_by` in the same literal. Those two statements
/// contradict each other: the row says the *instance* did this while naming a
/// specific person as having done it. On a GDPR erasure that is the record a
/// regulator is handed, and it is the one document in this codebase whose whole
/// purpose is to be relied on by someone who was not present.
///
/// Elsewhere in this pass a null person column is *not* enough to decide what
/// acted, because the null now means either "no person" or "a person who must
/// not be named". Here it is enough, and the reason is specific: the only
/// producer of [`ErasePayload`] is `POST /gdpr/subject_requests`, which takes
/// `v1/gdpr.rs::require_person` and **refuses an API key outright** rather than
/// nulling it — precisely because `erasure_certificate` has no `actor_kind`
/// column to say a credential asked. So a `Some` here is a session user by
/// construction, and a `None` is genuinely nobody: retention or an operator's
/// direct enqueue, with no person to name.
///
/// If a second producer of `ErasePayload` ever appears, that reasoning stops
/// holding and this function has to take the scope instead — the refusal in
/// `v1/gdpr.rs` is load-bearing for it.
const fn erasure_actor_kind(requested_by: Option<UserId>) -> ActorKind {
    match requested_by {
        Some(_) => ActorKind::User,
        None => ActorKind::System,
    }
}

/// sign the certificate with.
#[expect(
    clippy::too_many_lines,
    reason = "the eight passes run in one transaction and their ORDER is the safety \
              property (suppression first, see the module docs); hoisting them into \
              helpers that each take a connection would let a future edit reorder them \
              without the reason being visible at the call site"
)]
pub async fn erase(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    job_id: JobId,
    payload: &ErasePayload,
) -> Result<Certificate, EraseError> {
    let normalized =
        normalize_email(&payload.email).map_err(|problem| EraseError::InvalidAddress {
            value: payload.email.clone(),
            detail: problem.to_string(),
        })?;
    // Refuse before touching anything if the certificate could never be signed:
    // an unsigned certificate is not a certificate.
    let keyring = ctx.keyring().cloned().ok_or(EraseError::NoKeyring)?;

    let subject_sha256 = normalized.sha256.clone();
    let normalized_address = normalized.normalized.clone();
    let requested_by = payload.requested_by_user_id;
    let requested_at = payload.requested_at.unwrap_or_else(|| ctx.now());
    let now = ctx.now();
    let event_id = EventId::new();

    let scope = WorkspaceScope::system_for(workspace);
    let coverage = scoped_transaction(ctx.pool(), &scope, move |conn| {
        let subject_sha256 = subject_sha256.clone();
        let normalized_address = normalized_address.clone();
        Box::pin(async move {
            // The audit log is a hash chain and its trigger refuses an UPDATE
            // unless the session says an erasure is in progress. Announcing it
            // is the mechanism `0011_audit_log.sql` §10.4 designed for exactly
            // this, and `true` scopes it to this transaction so it cannot leak
            // onto the next borrower of the connection.
            sqlx::query("select set_config('app.erasure', 'on', true)")
                .execute(&mut *conn)
                .await?;

            let mut coverage: Vec<Coverage> = Vec::new();

            // ── 1. Suppress FIRST. See the module docs on ordering. ─────────
            let suppressed = suppress_hash(conn, workspace, &subject_sha256, now).await?;
            coverage.push(Coverage {
                table: "suppression_entry".to_owned(),
                rows_deleted: 0,
                rows_anonymized: suppressed,
            });

            // ── 2. The leads themselves. ────────────────────────────────────
            let lead_ids = find_leads(conn, workspace, &subject_sha256).await?;
            let leads = erase_leads(conn, workspace, &subject_sha256, now).await?;
            coverage.push(Coverage {
                table: "lead".to_owned(),
                rows_deleted: 0,
                rows_anonymized: leads,
            });

            // ── 3. The tombstone, so a re-import cannot resurrect them. ─────
            let tombstone_id = write_tombstone(
                conn,
                workspace,
                &subject_sha256,
                requested_by,
                event_id,
                now,
            )
            .await?;

            // ── 4. Messages and their stored bytes. ─────────────────────────
            let messages =
                anonymize_messages(conn, workspace, &lead_ids, &normalized_address).await?;
            coverage.push(Coverage {
                table: "message".to_owned(),
                rows_deleted: 0,
                rows_anonymized: messages,
            });
            let raws = purge_message_raw(conn, workspace, &lead_ids, now).await?;
            coverage.push(Coverage {
                table: "message_raw".to_owned(),
                rows_deleted: 0,
                rows_anonymized: raws,
            });

            // ── 5. Threads: the participant index carries the address. ──────
            let participants =
                delete_thread_participants(conn, workspace, &normalized_address).await?;
            coverage.push(Coverage {
                table: "thread_participant".to_owned(),
                rows_deleted: participants,
                rows_anonymized: 0,
            });
            let threads = detach_threads(conn, workspace, &lead_ids).await?;
            coverage.push(Coverage {
                table: "thread".to_owned(),
                rows_deleted: 0,
                rows_anonymized: threads,
            });

            // ── 6. The event log: keep the fact, lose the payload. ──────────
            let events = redact_events(conn, workspace, &lead_ids, now).await?;
            coverage.push(Coverage {
                table: "event".to_owned(),
                rows_deleted: 0,
                rows_anonymized: events,
            });

            // ── 7. The audit log: redact the six permitted columns. ─────────
            let audit = redact_audit_log(conn, workspace, &lead_ids).await?;
            coverage.push(Coverage {
                table: "audit_log_entry".to_owned(),
                rows_deleted: 0,
                rows_anonymized: audit,
            });

            // ── 8. Derived rollups. ─────────────────────────────────────────
            //
            // `fact_daily` and `fact_daily_workspace` are counters at day ×
            // campaign × mailbox grain. They contain no lead id, no address and
            // no name — there is nothing in them to erase, and decrementing
            // them would silently restate historical deliverability rates.
            // Recorded as a zero line so the certificate says "we looked" rather
            // than being silent about the tables an auditor will ask about.
            coverage.push(Coverage {
                table: "fact_daily".to_owned(),
                rows_deleted: 0,
                rows_anonymized: 0,
            });

            Ok::<_, DbError>((coverage, tombstone_id))
        })
    })
    .await?;

    let (coverage, tombstone_id) = coverage;
    let rows_deleted: i64 = coverage.iter().map(|c| c.rows_deleted).sum();
    let rows_anonymized: i64 = coverage.iter().map(|c| c.rows_anonymized).sum();

    let version = keyring.active();
    let signature = sign_certificate(&keyring, version, &normalized.sha256, &coverage, now)
        .ok_or(EraseError::NoKeyring)?;

    let certificate = Certificate {
        tables_touched: coverage.clone(),
        rows_deleted,
        rows_anonymized,
        suppression_hash_retained: true,
        completed_at: now,
        signature: hex::encode(&signature),
        signature_version: version.get(),
    };

    // The certificate row and the proof event go in one transaction. A
    // certificate with no event, or an event with no certificate, is a proof
    // with a hole in it.
    let subject = normalized.sha256.clone();
    let coverage_json = serde_json::to_value(&coverage).unwrap_or(serde_json::Value::Null);
    let signature_bytes = signature.clone();
    let scope = WorkspaceScope::system_for(workspace);
    scoped_transaction(ctx.pool(), &scope, move |conn| {
        let subject = subject.clone();
        let coverage_json = coverage_json.clone();
        let signature_bytes = signature_bytes.clone();
        Box::pin(async move {
            sqlx::query(
                "insert into erasure_certificate \
                     (id, workspace_id, job_id, subject_sha256, requested_at, completed_at, \
                      requested_by_user_id, coverage, rows_deleted, rows_anonymized, \
                      suppression_hash_retained, tombstone_id, event_id, signature, \
                      signature_version) \
                 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,$11,$12,$13,$14) \
                 on conflict (workspace_id, subject_sha256, completed_at) do nothing",
            )
            .bind(uuid::Uuid::now_v7())
            .bind(workspace.as_uuid())
            .bind(job_id.as_uuid())
            .bind(&subject)
            .bind(requested_at)
            .bind(now)
            .bind(requested_by.map(|id| id.as_uuid()))
            .bind(&coverage_json)
            .bind(rows_deleted)
            .bind(rows_anonymized)
            .bind(tombstone_id)
            .bind(event_id.as_uuid())
            .bind(&signature_bytes)
            .bind(i32::try_from(version.get()).unwrap_or(i32::MAX))
            .execute(&mut *conn)
            .await?;

            // The event carries the digest, never the address — an append-only
            // log that is also delivered to webhook subscribers is the last
            // place a plaintext address should end up.
            let appended = tp_db::repo::event::append(
                conn,
                &NewEvent {
                    id: event_id,
                    occurred_at: now,
                    workspace_id: Some(workspace),
                    event_type: "data_erased".to_owned(),
                    resource_type: "workspace".to_owned(),
                    resource_id: workspace.as_uuid(),
                    campaign_id: None,
                    lead_id: None,
                    mailbox_id: None,
                    thread_id: None,
                    actor_kind: erasure_actor_kind(requested_by),
                    actor_user_id: requested_by,
                    actor_api_key_id: None,
                    data: serde_json::json!({
                        "subject_sha256": hex::encode(&subject),
                        "rows_deleted": rows_deleted,
                        "rows_anonymized": rows_anonymized,
                        "suppression_hash_retained": true,
                    }),
                },
            )
            .await?;
            if appended == Appended::UnknownType {
                // A deployment gap, not a request failure: the erasure happened
                // and the certificate row records it. Said out loud rather than
                // swallowed, because "the proof link is missing" is exactly the
                // thing an auditor would want to know.
                tracing::warn!(
                    "webhook_event_type has no `data_erased` row; the erasure proof event \
                     was not written"
                );
            }
            Ok::<_, DbError>(())
        })
    })
    .await?;

    Ok(certificate)
}

// ── The individual passes ───────────────────────────────────────────────────

/// Ensure a hash-only suppression entry exists. Returns 1 if one is now live.
///
/// `entry_type = 'hash'` carries **no plaintext** — which is what makes it
/// survivable after erasure. The unique index on `(workspace_id, value_sha256)
/// where removed_at is null and entry_type = 'hash'` makes this idempotent.
async fn suppress_hash(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    subject_sha256: &[u8],
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    sqlx::query(
        "insert into suppression_entry \
             (id, workspace_id, entry_type, value, value_sha256, reason, source, scope, \
              unsuppressible, created_at) \
         values ($1, $2, 'hash', null, $3, 'global_do_not_contact', 'gdpr_erasure', \
                 'workspace', false, $4) \
         on conflict do nothing",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(subject_sha256)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    let (live,): (i64,) = sqlx::query_as(
        "select count(*) from suppression_entry \
          where workspace_id = $1 and value_sha256 = $2 and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(subject_sha256)
    .fetch_one(&mut *conn)
    .await?;
    Ok(live)
}

/// The lead ids this address resolves to, before they are cleared.
///
/// Collected first because every later pass keys off the lead id, and the
/// address is gone by the time they run.
async fn find_leads(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    subject_sha256: &[u8],
) -> Result<Vec<uuid::Uuid>, DbError> {
    let rows: Vec<(uuid::Uuid,)> =
        sqlx::query_as("select id from lead where workspace_id = $1 and email_sha256 = $2")
            .bind(workspace.as_uuid())
            .bind(subject_sha256)
            .fetch_all(&mut *conn)
            .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Clear every personal column on the lead, keeping the row.
///
/// The row survives so that foreign keys pointing at it, the campaign history
/// and the engagement counters stay coherent — and so `erased_at` can say what
/// happened, which a deleted row could not.
async fn erase_leads(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    subject_sha256: &[u8],
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    // `email_sha256` is cleared last in the same statement — it is the lookup
    // key for this very query, and it is also a digest of the address, which is
    // personal data under Recital 26. The tombstone keeps the one copy that has
    // to survive.
    let result = sqlx::query(
        "update lead set \
             email = null, email_normalized = null, email_sha256 = null, identity_key = null, \
             first_name = null, last_name = null, full_name = null, title = null, \
             phone = null, linkedin_url = null, linkedin_urn = null, \
             city = null, state = null, custom = '{}'::jsonb, \
             deleted_at = coalesce(deleted_at, $3), erased_at = coalesce(erased_at, $3), \
             delete_reason_code = 'ERASED', recoverable_until = null, \
             row_version = row_version + 1, updated_at = $3 \
           where workspace_id = $1 and email_sha256 = $2 and erased_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(subject_sha256)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Write the tombstone that makes a silent re-import impossible.
async fn write_tombstone(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    subject_sha256: &[u8],
    requested_by: Option<UserId>,
    event_id: EventId,
    now: DateTime<Utc>,
) -> Result<uuid::Uuid, DbError> {
    let id = uuid::Uuid::now_v7();
    let row: Option<(uuid::Uuid,)> = sqlx::query_as(
        "insert into lead_tombstone \
             (id, workspace_id, email_sha256, erased_at, erased_by_user_id, reason, event_id) \
         values ($1,$2,$3,$4,$5,'gdpr_erasure',$6) \
         on conflict (workspace_id, email_sha256) do update set erased_at = lead_tombstone.erased_at \
         returning id",
    )
    .bind(id)
    .bind(workspace.as_uuid())
    .bind(subject_sha256)
    .bind(now)
    .bind(requested_by.map(|user| user.as_uuid()))
    .bind(event_id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map_or(id, |(existing,)| existing))
}

/// Clear the personal fields of every message the subject appears in.
///
/// Matched by lead id **and** by address, because an inbound message that was
/// never matched to a lead still names the person in `from_email`.
async fn anonymize_messages(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[uuid::Uuid],
    address: &str,
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "update message set \
             from_email = $4, from_name = null, to_emails = '{}', cc_emails = '{}', \
             bcc_emails = '{}', reply_to_email = null, return_path = null, \
             subject = null, subject_normalised = null, \
             body_text = null, body_html = null, snippet = null, \
             headers = '{}'::jsonb \
           where workspace_id = $1 \
             and (lead_id = any($2::uuid[]) \
                  or lower(from_email) = $3 \
                  or exists (select 1 from unnest(to_emails) as recipient \
                              where lower(recipient) = $3)) \
             and from_email <> $4",
    )
    .bind(workspace.as_uuid())
    .bind(lead_ids)
    .bind(address)
    .bind(ERASED_ADDRESS)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Drop the stored MIME, keeping the row so "purged" stays distinguishable from
/// "never captured".
async fn purge_message_raw(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[uuid::Uuid],
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "update message_raw r set raw = null, purged_at = $3 \
           where r.workspace_id = $1 and r.raw is not null \
             and exists (select 1 from message m \
                          where m.id = r.message_id and m.workspace_id = r.workspace_id \
                            and m.lead_id = any($2::uuid[]))",
    )
    .bind(workspace.as_uuid())
    .bind(lead_ids)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Remove the participant index rows, which store the address in clear.
async fn delete_thread_participants(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    address: &str,
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "delete from thread_participant where workspace_id = $1 and email_normalised = $2",
    )
    .bind(workspace.as_uuid())
    .bind(address)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Detach threads from the erased lead and clear their denormalised
/// participant list and subject.
async fn detach_threads(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[uuid::Uuid],
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "update thread set lead_id = null, participants = '[]'::jsonb, \
             subject = null, subject_normalised = null \
           where workspace_id = $1 and lead_id = any($2::uuid[])",
    )
    .bind(workspace.as_uuid())
    .bind(lead_ids)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Rewrite the payload of every event about the subject, keeping the row.
///
/// This is the "erasure reaches the event log" promise in design-api.md §4.25.
/// The row survives because the *fact* that a reply arrived on a date is not
/// the data subject's personal data once the payload naming them is gone — and
/// because deleting it would silently restate the analytics derived from it.
async fn redact_events(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[uuid::Uuid],
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "update event set \
             data = jsonb_build_object('redacted', true, 'reason', 'gdpr_erasure'), \
             redacted_at = $3 \
           where workspace_id = $1 and lead_id = any($2::uuid[]) and redacted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(lead_ids)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

/// Redact the six columns `tp_audit_log_guard` permits, leaving the hash chain
/// intact.
///
/// This is the sharpest form of the tension the module resolves: the audit log
/// is the record that the erasure is auditable *against*, and it is also full of
/// the subject's data. Deleting rows would break `prev_hash`/`hash` and destroy
/// the tamper-evidence of every subsequent row. So the payload goes,
/// `payload_sha256` stays — the digest still proves what the payload *was*
/// without being able to reproduce it — and `redacted_at` records that this
/// happened.
async fn redact_audit_log(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[uuid::Uuid],
) -> Result<i64, DbError> {
    let result = sqlx::query(
        "update audit_log_entry set \
             actor_label = null, target_label = null, before_state = null, after_state = null, \
             ip = null, user_agent = null \
           where workspace_id = $1 and target_kind = 'lead' and target_id = any($2::uuid[]) \
             and redacted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(lead_ids)
    .execute(&mut *conn)
    .await?;
    Ok(i64::try_from(result.rows_affected()).unwrap_or(i64::MAX))
}

// ── Signing ─────────────────────────────────────────────────────────────────

/// The canonical bytes a certificate signature covers.
///
/// Deterministic and field-separated: the subject digest, the completion
/// instant, and every coverage line in the order it was produced. A certificate
/// whose counts were edited in the database stops verifying, which is the whole
/// point of signing a record nobody is allowed to UPDATE anyway — belt and
/// braces, because a `DELETE`+`INSERT` by a superuser would defeat the grant
/// but not the MAC.
#[must_use]
pub fn canonical_body(
    subject_sha256: &[u8],
    coverage: &[Coverage],
    completed_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"outhey/erasure-certificate/v1\n");
    body.extend_from_slice(hex::encode(subject_sha256).as_bytes());
    body.push(b'\n');
    body.extend_from_slice(completed_at.timestamp().to_string().as_bytes());
    body.push(b'\n');
    for line in coverage {
        body.extend_from_slice(line.table.as_bytes());
        body.push(b'=');
        body.extend_from_slice(line.rows_deleted.to_string().as_bytes());
        body.push(b'/');
        body.extend_from_slice(line.rows_anonymized.to_string().as_bytes());
        body.push(b'\n');
    }
    body
}

/// Sign a certificate body under a master key version.
#[must_use]
pub fn sign_certificate(
    keyring: &Keyring,
    version: KeyVersion,
    subject_sha256: &[u8],
    coverage: &[Coverage],
    completed_at: DateTime<Utc>,
) -> Option<Vec<u8>> {
    use hmac::Mac as _;
    use hmac::digest::KeyInit as _;
    type HmacSha256 = hmac::Hmac<Sha256>;

    let mut key = [0_u8; 32];
    keyring
        .master(version)
        .ok()?
        .derive_bytes(CERTIFICATE_KEY_LABEL, &mut key)
        .ok()?;
    let mut hmac = HmacSha256::new_from_slice(&key).ok()?;
    hmac.update(&canonical_body(subject_sha256, coverage, completed_at));
    Some(hmac.finalize().into_bytes().to_vec())
}

/// Does a stored certificate still verify?
///
/// Used by `GET /gdpr/subject_requests/{id}/certificate`, so a controller
/// handing the document to a regulator can say the instance still stands behind
/// it rather than merely that a row exists.
#[must_use]
pub fn verify_certificate(
    keyring: Option<&Keyring>,
    version: KeyVersion,
    subject_sha256: &[u8],
    coverage: &[Coverage],
    completed_at: DateTime<Utc>,
    signature: &[u8],
) -> bool {
    let Some(keyring) = keyring else {
        return false;
    };
    let Some(expected) = sign_certificate(keyring, version, subject_sha256, coverage, completed_at)
    else {
        return false;
    };
    if expected.len() != signature.len() || expected.is_empty() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in expected.iter().zip(signature.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Is this address already erased in this workspace?
///
/// The check an import path should make before creating a lead. Exposed here
/// rather than buried in the erasure so the lead pipeline can adopt it without
/// depending on the job.
///
/// # Errors
///
/// An unparseable address, or any database failure.
pub async fn is_erased(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    email: &str,
) -> Result<bool, EraseError> {
    let normalized = normalize_email(email).map_err(|problem| EraseError::InvalidAddress {
        value: email.to_owned(),
        detail: problem.to_string(),
    })?;
    let digest = normalized.sha256.clone();
    let scope = WorkspaceScope::system_for(workspace);
    let found = scoped_transaction(ctx.pool(), &scope, move |conn| {
        let digest = digest.clone();
        Box::pin(async move {
            let row: Option<(bool,)> = sqlx::query_as(
                "select true from lead_tombstone where workspace_id = $1 and email_sha256 = $2",
            )
            .bind(workspace.as_uuid())
            .bind(&digest)
            .fetch_optional(&mut *conn)
            .await?;
            Ok::<_, DbError>(row.is_some())
        })
    })
    .await?;
    Ok(found)
}

/// One stored certificate, as the API reads it back.
#[derive(Debug, Clone)]
pub struct StoredCertificate {
    /// The certificate row.
    pub id: uuid::Uuid,
    /// The erasure job.
    pub job_id: Option<uuid::Uuid>,
    /// The subject digest, hex.
    pub subject_sha256: String,
    /// Coverage lines.
    pub coverage: Vec<Coverage>,
    /// Rows removed.
    pub rows_deleted: i64,
    /// Rows kept-but-cleared.
    pub rows_anonymized: i64,
    /// Whether the hash suppression survives.
    pub suppression_hash_retained: bool,
    /// When it finished.
    pub completed_at: DateTime<Utc>,
    /// Whether the signature still verifies against the loaded keyring.
    pub signature_valid: bool,
    /// Hex signature.
    pub signature: String,
}

/// Read a certificate back by the job that produced it.
///
/// # Errors
///
/// Any database failure.
pub async fn certificate_for_job(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    job_id: JobId,
) -> Result<Option<StoredCertificate>, EraseError> {
    let row = scoped_transaction(ctx.pool(), scope, move |conn| {
        Box::pin(async move {
            let row = sqlx::query(
                "select id, job_id, subject_sha256, coverage, rows_deleted, rows_anonymized, \
                        suppression_hash_retained, completed_at, signature, signature_version \
                   from erasure_certificate where job_id = $1",
            )
            .bind(job_id.as_uuid())
            .fetch_optional(&mut *conn)
            .await?;
            // Every column below is read strictly. A certificate is an
            // assertion about the past, so a column that fails to decode must
            // surface as an error rather than as a plausible-looking default —
            // in particular `completed_at`, which must never be substituted
            // with the current time. `coverage` keeps a lenient decode because
            // its shape is already constrained by the `tp_erasure_coverage_ok`
            // CHECK and any drift is caught by the signature check below.
            let Some(row) = row else {
                return Ok::<_, DbError>(None);
            };
            let coverage: Vec<Coverage> = row
                .try_get::<serde_json::Value, _>("coverage")
                .ok()
                .and_then(|value| serde_json::from_value(value).ok())
                .unwrap_or_default();
            Ok::<_, DbError>(Some((
                row.try_get::<uuid::Uuid, _>("id")?,
                row.try_get::<Option<uuid::Uuid>, _>("job_id")?,
                row.try_get::<Vec<u8>, _>("subject_sha256")?,
                coverage,
                row.try_get::<i64, _>("rows_deleted")?,
                row.try_get::<i64, _>("rows_anonymized")?,
                row.try_get::<bool, _>("suppression_hash_retained")?,
                row.try_get::<DateTime<Utc>, _>("completed_at")?,
                row.try_get::<Vec<u8>, _>("signature")?,
                row.try_get::<i32, _>("signature_version")?,
            )))
        })
    })
    .await?;

    let Some((
        id,
        job,
        subject,
        coverage,
        rows_deleted,
        rows_anonymized,
        suppression,
        completed_at,
        signature,
        version,
    )) = row
    else {
        return Ok(None);
    };

    let signature_valid = KeyVersion::new(u32::try_from(version).unwrap_or(1)).is_some_and(|v| {
        verify_certificate(
            ctx.keyring().map(std::convert::AsRef::as_ref),
            v,
            &subject,
            &coverage,
            completed_at,
            &signature,
        )
    });

    Ok(Some(StoredCertificate {
        id,
        job_id: job,
        subject_sha256: hex::encode(&subject),
        coverage,
        rows_deleted,
        rows_anonymized,
        suppression_hash_retained: suppression,
        completed_at,
        signature_valid,
        signature: hex::encode(&signature),
    }))
}

fn to_job_error(error: EraseError) -> JobError {
    match error {
        EraseError::Db(inner) => JobError::retryable("database_error", inner.to_string()),
        other @ (EraseError::InvalidAddress { .. } | EraseError::NoKeyring) => {
            JobError::permanent("erasure_refused", other.to_string())
        }
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(GdprEraseHandler)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyring() -> Keyring {
        Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("a 32-byte test key")
    }

    // ── what acted ──────────────────────────────────────────────────────────

    #[test]
    fn the_proof_event_does_not_say_the_system_did_what_a_named_person_did() {
        // The inverse fabrication. The event was built with
        // `actor_kind: ActorKind::System` and `actor_user_id: requested_by` in
        // the same literal, so an erasure a person lodged produced a row saying
        // the instance did it while naming them — a self-contradicting record,
        // on the one document a regulator is handed.
        assert_eq!(erasure_actor_kind(Some(UserId::new())), ActorKind::User);

        // And still the instance when genuinely nobody asked: retention, or an
        // operator enqueueing the job directly. `v1/gdpr.rs::require_person`
        // refuses an API key outright rather than nulling it, so a `None` here
        // cannot be a credential wearing a null.
        assert_eq!(erasure_actor_kind(None), ActorKind::System);
    }

    #[test]
    fn the_proof_event_kind_and_its_named_person_agree() {
        // The property that was violated: naming somebody and claiming the
        // instance acted are not both true of the same row.
        for requested_by in [Some(UserId::new()), None] {
            let kind = erasure_actor_kind(requested_by);
            assert_eq!(
                kind == ActorKind::User,
                requested_by.is_some(),
                "a `data_erased` event may not name a person and credit the instance"
            );
        }
    }

    fn coverage() -> Vec<Coverage> {
        vec![
            Coverage {
                table: "lead".to_owned(),
                rows_deleted: 0,
                rows_anonymized: 1,
            },
            Coverage {
                table: "message".to_owned(),
                rows_deleted: 0,
                rows_anonymized: 42,
            },
        ]
    }

    #[test]
    fn a_certificate_verifies_against_the_body_it_was_signed_over() {
        let keyring = keyring();
        let version = keyring.active();
        let subject = [7_u8; 32];
        let at = Utc::now();
        let signature = sign_certificate(&keyring, version, &subject, &coverage(), at)
            .expect("a key is loaded");
        assert!(verify_certificate(
            Some(&keyring),
            version,
            &subject,
            &coverage(),
            at,
            &signature
        ));
    }

    #[test]
    fn editing_the_counts_breaks_the_signature() {
        // The property: a certificate whose numbers were changed in the database
        // stops verifying. The grant already withholds UPDATE; this survives a
        // DELETE-and-reinsert by somebody who has it.
        let keyring = keyring();
        let version = keyring.active();
        let subject = [7_u8; 32];
        let at = Utc::now();
        let signature = sign_certificate(&keyring, version, &subject, &coverage(), at)
            .expect("a key is loaded");

        let mut tampered = coverage();
        if let Some(line) = tampered.get_mut(1) {
            line.rows_anonymized = 0;
        }
        assert!(
            !verify_certificate(Some(&keyring), version, &subject, &tampered, at, &signature),
            "a certificate that under-reports what it covered must not verify"
        );
    }

    #[test]
    fn a_certificate_for_one_subject_does_not_verify_for_another() {
        let keyring = keyring();
        let version = keyring.active();
        let at = Utc::now();
        let signature = sign_certificate(&keyring, version, &[7_u8; 32], &coverage(), at)
            .expect("a key is loaded");
        assert!(!verify_certificate(
            Some(&keyring),
            version,
            &[8_u8; 32],
            &coverage(),
            at,
            &signature
        ));
    }

    #[test]
    fn a_process_with_no_key_cannot_pretend_a_certificate_is_valid() {
        assert!(!verify_certificate(
            None,
            keyring().active(),
            &[7_u8; 32],
            &coverage(),
            Utc::now(),
            &[0_u8; 32]
        ));
    }

    #[test]
    fn the_canonical_body_carries_no_address_only_a_digest() {
        let body = canonical_body(&[7_u8; 32], &coverage(), Utc::now());
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("lead=0/1"));
        assert!(text.contains(&hex::encode([7_u8; 32])));
        assert!(
            !text.contains('@'),
            "no address may appear in the signed body"
        );
    }

    #[test]
    fn the_canonical_body_is_order_sensitive_so_lines_cannot_be_shuffled() {
        let at = Utc::now();
        let mut reversed = coverage();
        reversed.reverse();
        assert_ne!(
            canonical_body(&[7_u8; 32], &coverage(), at),
            canonical_body(&[7_u8; 32], &reversed, at)
        );
    }

    #[test]
    fn the_erased_address_can_never_resolve() {
        // RFC 2606 reserves `.invalid`, so a bug that tried to send to the
        // sentinel fails at DNS rather than at somebody's inbox.
        assert!(ERASED_ADDRESS.ends_with(".invalid"));
    }

    #[test]
    fn the_job_kind_matches_the_schema_regex() {
        assert_eq!(GdprEraseHandler.kind(), "gdpr.erase");
    }

    #[test]
    fn an_erasure_is_requeued_rather_than_quarantined_on_lease_expiry() {
        // Erasure puts nothing on the wire and every statement is idempotent, so
        // the recoverable default is right; leaving a half-finished erasure for
        // a human to notice would be a controller obligation silently unmet.
        assert!(GdprEraseHandler.on_lease_expiry().is_automatic());
    }

    #[tokio::test]
    async fn an_unparseable_address_is_refused_permanently_and_touches_nothing() {
        let ctx = crate::AppCtx::build(crate::CtxParts::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                .expect("a lazy pool needs no server"),
            crate::AppConfig::for_tests(),
            tokio_util::sync::CancellationToken::new(),
        ));
        let job = JobEnvelope {
            id: JobId::new(),
            kind: ERASE_KIND.to_owned(),
            workspace_id: Some(WorkspaceId::new()),
            payload: serde_json::json!({ "email": "not-an-address" }),
            attempt: 1,
        };
        let error = GdprEraseHandler
            .run(&ctx, &job)
            .await
            .expect_err("there is nothing to hash and nothing to suppress");
        assert_eq!(error.code(), "erasure_refused");
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn an_erasure_with_no_workspace_is_refused_before_any_query() {
        let ctx = crate::AppCtx::build(crate::CtxParts::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                .expect("a lazy pool needs no server"),
            crate::AppConfig::for_tests(),
            tokio_util::sync::CancellationToken::new(),
        ));
        let job = JobEnvelope {
            id: JobId::new(),
            kind: ERASE_KIND.to_owned(),
            workspace_id: None,
            payload: serde_json::json!({ "email": "a@b.test" }),
            attempt: 1,
        };
        let error = GdprEraseHandler
            .run(&ctx, &job)
            .await
            .expect_err("erasure is a per-controller obligation");
        assert_eq!(error.code(), "workspace_required");
    }
}
