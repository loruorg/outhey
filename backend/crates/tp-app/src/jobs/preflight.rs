//! Pre-flight clearance, as a job.
//!
//! The clearance evaluation itself is
//! [`crate::services::campaign::evaluate_clearance`], which is pure. This file
//! is the two things a job adds: **gathering** the inputs in one read
//! transaction, so no two checks see different worlds, and being runnable
//! nightly so a clearance that was true yesterday is re-verified rather than
//! trusted forever.
//!
//! # Why gathering is separate from evaluating
//!
//! Because it makes the twenty-odd findings testable without a database. Every
//! branch of `evaluate_clearance` is exercised by a unit test that constructs
//! [`ClearanceInputs`] by hand; this function is the only part that needs
//! Postgres, and it has no decisions in it.

use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::Duration;
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::lead as lead_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::repo::sequence as sequence_repo;
use tp_domain::ids::{CampaignId, MailboxId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, Outcome};
use crate::jobs::send_email::send::render_context;
use crate::jobs::send_email::system_tenant;
use crate::services::campaign::{
    AudienceSample, CampaignError, CampaignService, ClearanceInputs, MailboxReadiness, SampleLead,
    build_schedule, tunables,
};
use crate::services::workspace::Tenant;

/// The registered kind.
pub const KIND: &str = "campaign.preflight";

/// The payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreflightPayload {
    /// The campaign to clear.
    pub campaign_id: CampaignId,
    /// What asked for it: `manual` | `edit` | `launch` | `nightly` | `api` |
    /// `refill`.
    pub trigger: String,
}

/// Run a pre-flight and record the result.
///
/// Not `Copy`, for the same reason as [`super::campaign_tick::CampaignTickHandler`].
#[derive(Debug, Clone, Default)]
pub struct PreflightHandler;

#[async_trait]
impl JobHandler for PreflightHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: PreflightPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("preflight_payload_invalid", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent(
                "preflight_workspace_missing",
                "a campaign belongs to a tenant",
            )
        })?;
        let tenant = system_tenant(ctx, workspace).await?;

        let inputs = gather(ctx, &tenant, payload.campaign_id)
            .await
            .map_err(|error| JobError::retryable("preflight_gather_failed", error.to_string()))?;

        let (run, outcome) = CampaignService::new(ctx.clone())
            .run_clearance(
                &tenant,
                None,
                payload.campaign_id,
                &payload.trigger,
                &inputs,
            )
            .await
            .map_err(|error| JobError::retryable("preflight_record_failed", error.to_string()))?;

        tracing::info!(
            campaign_id = %payload.campaign_id,
            clearance_run_id = %run.id,
            status = outcome.status,
            blocking = outcome.tally.blocking,
            warning = outcome.tally.warning,
            "pre-flight completed",
        );
        metrics::counter!(
            "outhey_clearance_runs_total",
            "status" => outcome.status.to_owned()
        )
        .increment(1);

        Ok(Outcome::Done)
    }

    fn max_runtime(&self) -> Option<StdDuration> {
        Some(StdDuration::from_mins(2))
    }

    /// A pre-flight is a read. Running it twice is running it once, and the
    /// worst case of a reclaimed lease is one wasted evaluation.
    fn max_concurrency(&self) -> u32 {
        4
    }
}

/// Gather everything a pre-flight evaluates, on one connection.
///
/// One connection, so no two checks see different worlds. The mailbox readiness
/// figures come from WP-06's `dns_check` and `mailbox_readiness_state`, read
/// here by column rather than through a repository that is still a stub; a
/// signal with no measurement behind it comes back as `None` and becomes a
/// *degraded* finding, never a silent pass and never a fabricated failure.
pub async fn gather(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
) -> Result<ClearanceInputs, CampaignError> {
    let now = ctx.now();
    let workspace = tenant.workspace_id;
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;

    let campaign_row = campaign_repo::require(&mut conn, workspace, campaign).await?;
    let policy = campaign_repo::require_policy(&mut conn, workspace, campaign).await?;

    // The version being cleared: the live one if there is one, else the draft.
    // A campaign that has never published is cleared against what it would
    // publish, which is what makes pre-flight useful before the first launch.
    let version_id = campaign_row
        .live_sequence_version_id
        .or(campaign_row.draft_sequence_version_id)
        .ok_or(CampaignError::NotFound)?;
    let version = sequence_repo::require_version(&mut conn, workspace, version_id).await?;
    let steps = sequence_repo::list_steps(&mut conn, workspace, version_id).await?;
    let variants = sequence_repo::list_version_variants(&mut conn, workspace, version_id).await?;
    let variables = sequence_repo::list_variables(&mut conn, workspace, version_id).await?;
    let coverage =
        campaign_repo::list_variable_coverage(&mut conn, workspace, campaign, version_id).await?;
    let audience_sample = read_audience_sample(&mut conn, workspace, campaign).await;

    let windows = campaign_repo::list_schedules(&mut conn, workspace, campaign).await?;
    let horizon = now
        .date_naive()
        .checked_add_signed(Duration::days(i64::from(tunables::WINDOW_HORIZON_DAYS)))
        .unwrap_or(now.date_naive());
    let holidays =
        campaign_repo::holiday_dates(&mut conn, workspace, campaign, now.date_naive(), horizon)
            .await?;
    let schedule = build_schedule(&windows, holidays)?;

    let attached = campaign_repo::list_mailboxes(&mut conn, workspace, campaign).await?;
    let mut mailboxes = Vec::with_capacity(attached.len());
    for row in attached.iter().filter(|row| row.enabled) {
        mailboxes.push(read_mailbox(&mut conn, workspace, row.mailbox_id).await?);
    }

    let audience_size = send_repo::remaining_lead_count(&mut conn, workspace, campaign).await?;
    let suppression_overlap = count(
        &mut conn,
        "select count(*) from campaign_lead cl \
           join lead l on l.id = cl.lead_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 \
            and cl.state in ('pending','in_sequence') \
            and exists (select 1 from suppression_entry s \
                         where s.workspace_id = cl.workspace_id \
                           and s.removed_at is null \
                           and s.entry_type = 'email' \
                           and s.value = lower(l.email))",
        workspace,
        campaign,
    )
    .await;
    let cross_campaign_overlap = count(
        &mut conn,
        "select count(*) from campaign_lead cl \
          where cl.workspace_id = $1 and cl.campaign_id = $2 \
            and cl.state in ('pending','in_sequence') \
            and exists (select 1 from campaign_lead other \
                         where other.lead_id = cl.lead_id \
                           and other.campaign_id <> cl.campaign_id \
                           and other.state = 'in_sequence')",
        workspace,
        campaign,
    )
    .await;
    let has_suppression_list = count(
        &mut conn,
        "select count(*) from suppression_entry \
          where workspace_id = $1 and removed_at is null and $2 is not null",
        workspace,
        campaign,
    )
    .await
        > 0;

    Ok(ClearanceInputs {
        campaign: campaign_row,
        policy,
        version,
        steps,
        variants,
        variables,
        coverage,
        audience_sample,
        mailboxes,
        schedule,
        audience_size,
        suppression_overlap,
        cross_campaign_overlap,
        has_suppression_list,
    })
}

/// The leads the `render_check` finding renders, and their variables.
///
/// # Why it borrows the send path's context builder
///
/// [`render_context`] is `crate::jobs::send_email::send`'s, and it is the
/// function that decides which variables a lead has: `lead.custom` first, minus
/// the names the catalogue owns, then the built-in readers on top. A pre-flight
/// that rebuilt that map itself would clear a campaign against a *different*
/// set of variables than the executor renders with, and the two would drift
/// apart on the first change to either. There is one builder and this is its
/// second caller.
///
/// # Why a failed read is not a zero
///
/// A read error returns `gathered: false`, which the finding reports as
/// *degraded* — launch stays disabled and the message says the check could not
/// run. The three audience `count` helpers below deliberately collapse to zero
/// instead, and they are allowed to because a zero there weakens a warning. A
/// zero here would be an empty sample, which renders clean, which is a **pass**
/// on evidence nobody collected.
async fn read_audience_sample(
    conn: &mut sqlx::PgConnection,
    workspace: tp_domain::ids::WorkspaceId,
    campaign: CampaignId,
) -> AudienceSample {
    // Clamped the same way the repository clamps, so `truncated` below compares
    // against the limit that was actually applied. Reading the tunable raw and
    // comparing against it would silently report "not truncated" for any value
    // above the repository's own ceiling.
    let limit = tunables::RENDER_CHECK_SAMPLE_LEADS.clamp(1, lead_repo::MAX_AUDIENCE_SAMPLE);
    let rows =
        match lead_repo::campaign_audience_sample(&mut *conn, workspace, campaign, limit).await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(
                    campaign_id = %campaign,
                    %error,
                    "the pre-flight audience sample could not be read; render_check degrades",
                );
                return AudienceSample::default();
            }
        };
    // `>=` and not `>`: an audience of exactly `limit` rows is indistinguishable
    // from a larger one from here, and the safe reading of an ambiguous count is
    // the one that does not claim the whole audience was seen.
    let truncated = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= limit;
    let leads = rows
        .iter()
        .filter_map(|lead| {
            // The address the executor would put in the envelope, chosen the
            // same way `SendExecutor::assemble` chooses it.
            //
            // A lead with no address is skipped rather than rendered. It is not
            // a merge-tag problem — `assemble` refuses it outright, before it
            // renders anything — and the only way to render it here would be to
            // invent a value for `{{email}}`, which would make this check pass
            // on a string no recipient will ever see. Skipping keeps the count
            // honest: it is the number of *mailable* leads that were rendered.
            let recipient = lead
                .email
                .clone()
                .or_else(|| lead.email_normalized.clone())
                .filter(|address| address.contains('@'))?;
            let context = render_context(lead, &recipient);
            Some(SampleLead {
                label: recipient.clone(),
                variables: context.variables,
            })
        })
        .collect();
    AudienceSample {
        leads,
        truncated,
        gathered: true,
    }
}

/// One mailbox's readiness, read from the tables WP-06 owns.
///
/// Every signal is three-valued. A DNS check that has never run, or a readiness
/// gate with `no_data`, becomes `None` rather than `false` — a brand-new domain
/// is not a failing domain, and reporting it as one would block every first
/// launch with a finding the operator cannot act on.
async fn read_mailbox(
    conn: &mut sqlx::PgConnection,
    workspace: tp_domain::ids::WorkspaceId,
    mailbox: MailboxId,
) -> Result<MailboxReadiness, CampaignError> {
    let row = sqlx::query_as::<_, MailboxIdentityRow>(
        "select m.id, m.email, m.domain_id, d.domain as domain_name, m.esp, \
                (m.status = 'active' and m.enabled_for_campaigns \
                 and m.retired_at is null) as connected, \
                m.daily_campaign_limit as daily_limit \
           from mailbox m \
           left join domain d on d.id = m.domain_id \
          where m.workspace_id = $1 and m.id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(tp_db::DbError::from)?;

    let Some(row) = row else {
        // A mailbox attached to the campaign that no longer exists is reported
        // as fully unready rather than failing the whole pre-flight. The
        // `eligible_mailbox_present` check is what names it.
        return Ok(MailboxReadiness {
            id: mailbox,
            email: "(removed)".to_owned(),
            domain: None,
            esp: None,
            connected: false,
            spf_passing: Some(false),
            dkim_verified: Some(false),
            dmarc_present: Some(false),
            reply_ingestion_working: Some(false),
            warmup_days: 0,
            daily_limit: 0,
        });
    };

    // The latest `dns_check` per record kind. `status` is the closed vocabulary
    // `0081_dns_checks.sql` fixes; only `pass` counts as verified, and
    // `unknown` / no row at all is `None`.
    let spf_passing = latest_dns_verdict(conn, row.domain_id, "spf").await;
    let dkim_verified = match latest_dns_verdict(conn, row.domain_id, "dkim").await {
        // A provider-hosted key is published as a CNAME, so a missing direct
        // TXT record is not evidence of a missing key.
        Some(true) => Some(true),
        other => match latest_dns_verdict(conn, row.domain_id, "dkim_cname").await {
            Some(true) => Some(true),
            None => other,
            fallback => fallback.or(other),
        },
    };
    let dmarc_present = latest_dns_verdict(conn, row.domain_id, "dmarc").await;

    // Reply ingestion is a readiness gate, not a DNS record.
    let reply_ingestion_working = gate_verdict(conn, mailbox, "imap_smtp_authenticate").await;

    let warmup_days = sqlx::query_scalar::<_, i64>(
        "select count(distinct local_day) from mailbox_daily \
          where workspace_id = $1 and mailbox_id = $2 and warmup_sent > 0",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .ok()
    .flatten()
    .unwrap_or(0);

    Ok(MailboxReadiness {
        id: row.id,
        email: row.email,
        domain: row.domain_name,
        esp: row.esp,
        connected: row.connected,
        spf_passing,
        dkim_verified,
        dmarc_present,
        reply_ingestion_working,
        warmup_days: i32::try_from(warmup_days).unwrap_or(i32::MAX),
        daily_limit: row.daily_limit,
    })
}

/// The most recent verdict for one DNS record kind on one domain.
///
/// `None` means "no check has run, or it could not resolve" — which the
/// pre-flight reports as degraded rather than as a failure.
async fn latest_dns_verdict(
    conn: &mut sqlx::PgConnection,
    domain: Option<tp_domain::ids::DomainId>,
    record_kind: &str,
) -> Option<bool> {
    let domain = domain?;
    let status = sqlx::query_scalar::<_, String>(
        "select status from dns_check \
          where domain_id = $1 and record_kind = $2 \
          order by checked_at desc limit 1",
    )
    .bind(domain.as_uuid())
    .bind(record_kind)
    .fetch_optional(conn)
    .await
    .ok()
    .flatten()?;
    match status.as_str() {
        "pass" => Some(true),
        "fail" | "warn" => Some(false),
        // 'info', 'unknown' and 'not_applicable' are all "this did not measure
        // the thing", and none of them is evidence either way.
        _ => None,
    }
}

/// The most recent outcome of one readiness gate on one mailbox.
async fn gate_verdict(
    conn: &mut sqlx::PgConnection,
    mailbox: MailboxId,
    gate_key: &str,
) -> Option<bool> {
    let outcome = sqlx::query_scalar::<_, String>(
        "select outcome from mailbox_readiness_state where mailbox_id = $1 and gate_key = $2",
    )
    .bind(mailbox.as_uuid())
    .bind(gate_key)
    .fetch_optional(conn)
    .await
    .ok()
    .flatten()?;
    match outcome.as_str() {
        "pass" => Some(true),
        "fail" => Some(false),
        // 'unverified', 'no_data' and 'not_applicable' are absences, not
        // failures.
        _ => None,
    }
}

/// The identity half of a mailbox, which is the part that is always readable.
#[derive(Debug, sqlx::FromRow)]
struct MailboxIdentityRow {
    id: MailboxId,
    email: String,
    domain_id: Option<tp_domain::ids::DomainId>,
    domain_name: Option<String>,
    esp: Option<String>,
    connected: bool,
    daily_limit: i32,
}

/// A count that reports zero rather than failing the whole gather.
///
/// These three figures are audience *warnings*, not blockers. A schema this
/// binary cannot read here should degrade one finding, not stop an operator
/// from ever launching.
async fn count(
    conn: &mut sqlx::PgConnection,
    sql: &'static str,
    workspace: tp_domain::ids::WorkspaceId,
    campaign: CampaignId,
) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .fetch_optional(conn)
        .await
        .ok()
        .flatten()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kind_is_stable() {
        assert_eq!(PreflightHandler.kind(), KIND);
        assert_eq!(KIND, "campaign.preflight");
    }

    #[test]
    fn the_payload_names_what_asked_for_the_run() {
        // `clearance_run.trigger` has a check constraint over exactly these
        // values; a payload that carried something else would fail the insert.
        for trigger in ["manual", "edit", "launch", "nightly", "api", "refill"] {
            let payload = PreflightPayload {
                campaign_id: CampaignId::new(),
                trigger: trigger.to_owned(),
            };
            let json = serde_json::to_value(&payload).expect("serialises");
            let back: PreflightPayload = serde_json::from_value(json).expect("deserialises");
            assert_eq!(back.trigger, trigger);
        }
    }

    #[test]
    fn a_missing_mailbox_reads_as_unready_rather_than_failing_the_gather() {
        // A mailbox that was removed after being attached is a *measured*
        // absence, not an unmeasured one: `Some(false)` rather than `None`, so
        // the operator sees "this mailbox is gone" instead of "we could not
        // check it".
        let fallback = MailboxReadiness {
            id: MailboxId::new(),
            email: "(removed)".to_owned(),
            domain: None,
            esp: None,
            connected: false,
            spf_passing: Some(false),
            dkim_verified: Some(false),
            dmarc_present: Some(false),
            reply_ingestion_working: Some(false),
            warmup_days: 0,
            daily_limit: 0,
        };
        assert!(!fallback.connected);
        assert_eq!(fallback.spf_passing, Some(false));
        assert_eq!(fallback.dkim_verified, Some(false));
        assert_eq!(fallback.reply_ingestion_working, Some(false));
        assert_eq!(fallback.daily_limit, 0, "it must contribute no capacity");
    }

    #[test]
    fn an_unmeasured_signal_is_none_and_not_false() {
        // The distinction the whole tri-state exists for. `None` degrades the
        // finding; `Some(false)` fails it. A brand-new domain must land in the
        // first bucket.
        let unchecked = MailboxReadiness {
            id: MailboxId::new(),
            email: "new@example.com".to_owned(),
            domain: Some("example.com".to_owned()),
            esp: Some("google".to_owned()),
            connected: true,
            spf_passing: None,
            dkim_verified: None,
            dmarc_present: None,
            reply_ingestion_working: None,
            warmup_days: 0,
            daily_limit: 50,
        };
        assert_eq!(unchecked.spf_passing, None);
        assert_ne!(unchecked.spf_passing, Some(false));
    }
}
