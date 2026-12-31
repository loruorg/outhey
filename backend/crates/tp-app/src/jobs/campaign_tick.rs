//! The campaign tick: start what is due, finish what is done, refill what is
//! evergreen.
//!
//! One job per campaign, keyed on `lock_key = campaign:<uuid>` so that two
//! workers never tick the same campaign at once. It is deliberately small and
//! idempotent: every action it takes is either a state transition guarded by a
//! row lock or an upsert, so running it twice is running it once.
//!
//! # What a tick decides
//!
//! - A campaign whose `starts_at` has arrived leaves `scheduled` for `sending`.
//! - A campaign whose end condition is met is `completed`.
//! - A campaign that is stopping and has nothing in flight stops being
//!   `winding_down`.
//! - A campaign that wants to send and is held by a limit is `throttled` —
//!   a display state, not a status, because it will send again by itself.
//! - An evergreen campaign whose refill is due gets one, subject to its cap and
//!   its held-fraction threshold.
//!
//! It never sends. Sending is `send.email`'s, and a tick that could also
//! transmit would be a tick that has to hold a lease long enough to talk to
//! SMTP.
//!
//! # What enqueues this
//!
//! [`campaign_plan`] — the `campaign_plan` scheduler tick. Nothing did, for a
//! while, which meant every word above described work that never ran. See that
//! module's header for the shape of the loop and for why the planner lives in
//! its own file rather than in `jobs/mod.rs`.

/// The scheduler tick that enqueues this job. Attached here with `#[path]`
/// because `jobs/mod.rs` is WP-01's registration file (SPEC.md §5.0 rule 2);
/// the attribute resolves relative to `jobs/`, so this is the real
/// `jobs/campaign_plan.rs`.
#[path = "campaign_plan.rs"]
pub mod campaign_plan;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use tp_db::DbError;
use tp_db::queue::enqueue::{Enqueue, enqueue};
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::repo::sequence as sequence_repo;
use tp_domain::ids::{
    CampaignId, LeadId, MailboxId, ScheduledSendId, SequenceStepId, SequenceVariantId, TrackId,
};
use tp_domain::rotation::esp::{EspFamily, classify_host};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, Outcome};
use crate::jobs::send_email::{KIND as SEND_EMAIL_KIND, SendEmailPayload, system_tenant};
use crate::services::campaign::{
    CampaignError, CampaignService, Schedule, assignment_row, map_suppression_error, parse_tz,
    variants,
};
use crate::services::sending::{RotationCandidate, RotationPolicy, jitter, rotate};
use crate::services::suppression::{Subject, SuppressionService};
use crate::services::workspace::Tenant;

/// The registered kind.
pub const KIND: &str = "campaign.tick";

/// The payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CampaignTickPayload {
    /// The campaign to tick.
    pub campaign_id: CampaignId,
}

/// Enrolled leads one tick will look at.
///
/// The tick runs once a minute per campaign and every lead it plans costs one
/// small transaction, so this bounds the work rather than the campaign: a
/// backlog is drained a batch a minute, and [`PlanTally::considered`] against
/// this number is how an operator sees that happening.
pub const LEADS_PER_TICK: i64 = 200;

/// `scheduled_send.priority`'s column default. Lower runs first.
const SEND_PRIORITY: i16 = 100;

/// What one tick changed. Returned for the log and for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per thing a tick can change; a bitset or an enum would make the log line unreadable"
)]
pub struct TickReport {
    /// The campaign moved from scheduled to sending.
    pub started: bool,
    /// The campaign reached its end condition.
    pub completed: bool,
    /// A stop finished draining.
    pub drained: bool,
    /// The campaign is held by a limit.
    pub throttled: bool,
    /// An evergreen refill is due.
    pub refill_due: bool,
    /// What the planning half did.
    pub plan: PlanTally,
}

impl TickReport {
    /// Did the tick change anything at all?
    #[must_use]
    pub const fn is_noop(self) -> bool {
        !(self.started
            || self.completed
            || self.drained
            || self.throttled
            || self.refill_due
            || self.plan.changed())
    }
}

/// What the planning half of a tick did. Every lead it looked at is counted in
/// exactly one bucket, so "why did nothing send" has an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlanTally {
    /// Enrolled leads whose next step was due.
    pub considered: usize,
    /// Sends placed **and** `send.email` jobs enqueued, in one commit each.
    pub planned: usize,
    /// Leads whose previous send has not resolved yet.
    pub waiting: usize,
    /// Leads the suppression gate stopped at plan time.
    pub suppressed: usize,
    /// Leads that reached the end of the sequence.
    pub finished: usize,
    /// Leads whose step already had a send row — the dedupe index doing its job.
    pub duplicate: usize,
    /// Leads held because every variant of their step is paused.
    pub no_variant: usize,
    /// Leads that could not enter `in_sequence` because they are live in
    /// another campaign.
    pub live_elsewhere: usize,
    /// Leads whose `current_track_id` names a track this tick could not read.
    ///
    /// Counted rather than planned. The alternative — treating an unreadable
    /// track as "the main spine" — is how a lead sitting on a sub-sequence gets
    /// sent a step list it never entered, so an unresolvable pointer stops that
    /// lead and shows up here instead of quietly sending something.
    pub unresolved_track: usize,
    /// The rotation could not offer a mailbox, so the batch stopped.
    pub no_mailbox: bool,
    /// The schedule has no open minute inside the horizon.
    pub no_window: bool,
}

impl PlanTally {
    /// Did planning do anything worth reporting?
    ///
    /// [`Self::unresolved_track`] counts, even though nothing moved: a lead the
    /// tick refuses to plan every minute for ever is precisely the thing that
    /// must not be reported as "nothing was due".
    #[must_use]
    pub const fn changed(self) -> bool {
        self.planned > 0 || self.suppressed > 0 || self.finished > 0 || self.unresolved_track > 0
    }
}

/// Advance one campaign's lifecycle.
///
/// Not `Copy`: the registry holds handlers behind `Arc<dyn JobHandler>`, and
/// the trait takes `&self`, so a copyable zero-sized handler only earns a lint
/// about passing it by reference.
#[derive(Debug, Clone, Default)]
pub struct CampaignTickHandler;

#[async_trait]
impl JobHandler for CampaignTickHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: CampaignTickPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("tick_payload_invalid", error.to_string()))?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("tick_workspace_missing", "a campaign belongs to a tenant")
        })?;
        let tenant = system_tenant(ctx, workspace).await?;

        let report = tick(ctx, &tenant, payload.campaign_id)
            .await
            .map_err(|error| JobError::retryable("tick_failed", error.to_string()))?;

        if report.is_noop() {
            return Ok(Outcome::NoOp("nothing was due"));
        }
        Ok(Outcome::Done)
    }

    fn max_runtime(&self) -> Option<StdDuration> {
        Some(StdDuration::from_mins(1))
    }
}

/// The tick itself, callable directly so a test does not have to build a queue.
pub async fn tick(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
) -> Result<TickReport, crate::services::campaign::CampaignError> {
    let service = CampaignService::new(ctx.clone());
    let now = ctx.now();
    let mut report = TickReport::default();

    let row = service.get(tenant, campaign).await?;
    let status = row.status().unwrap_or(campaign_repo::CampaignStatus::Draft);

    // ── the stop is draining ────────────────────────────────────────────────
    if row.is_stopping() {
        let in_flight = service.winding_down(tenant, campaign).await?;
        if !in_flight {
            report.drained = true;
            let mut conn = tenant.scope.acquire(ctx.pool()).await?;
            campaign_repo::set_activity_state(
                &mut conn,
                tenant.workspace_id,
                campaign,
                campaign_repo::ActivityState::Stopped,
                now,
            )
            .await?;
        }
        return Ok(report);
    }

    if !row.continues_sequences() || row.starts_at.is_some_and(|start| start > now) {
        return Ok(report);
    }

    // ── the scheduled start has arrived ─────────────────────────────────────
    if row.activity_state == "scheduled" {
        report.started = true;
        let mut conn = tenant.scope.acquire(ctx.pool()).await?;
        campaign_repo::set_activity_state(
            &mut conn,
            tenant.workspace_id,
            campaign,
            campaign_repo::ActivityState::Sending,
            now,
        )
        .await?;
    }

    // ── the end condition ───────────────────────────────────────────────────
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    let by_lead_state =
        send_repo::lead_state_counts(&mut conn, tenant.workspace_id, campaign).await?;
    let live: i64 = by_lead_state
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "pending" | "in_sequence"))
        .map(|(_, count)| *count)
        .sum();
    let ends_by_date = row.ends_at.is_some_and(|at| at <= now);
    let ends_by_volume = match row.end_after_sends {
        Some(ceiling) => {
            let day_zero = now.checked_sub_signed(Duration::days(3_650)).unwrap_or(now);
            send_repo::campaign_day_used(&mut conn, tenant.workspace_id, campaign, day_zero).await?
                >= ceiling
        }
        None => false,
    };
    drop(conn);

    let evergreen_open = has_open_refill(ctx, tenant, campaign).await?;

    // ── plan what is due ────────────────────────────────────────────────────
    //
    // Before the end condition is *acted on*, because a campaign whose last
    // lead is still walking is not finished, and after `live` has been read, so
    // the completion test below sees the world as it was at the top of the tick
    // rather than a world this pass just changed.
    if !ends_by_date && !ends_by_volume {
        report.plan = plan_due_leads(ctx, tenant, &row, &service).await?;
    }
    // A partial pause must not refill, complete or clear its paused state.
    if !status.admits_new_sends() && !ends_by_date && !ends_by_volume {
        return Ok(report);
    }
    let planned_something = report.plan.planned > 0;

    if !planned_something && (ends_by_date || ends_by_volume || (live == 0 && !evergreen_open)) {
        // An evergreen campaign with no live leads is idle, not finished: its
        // whole point is that more arrive. Completing it would need an operator
        // to launch it again every time the segment emptied for an hour.
        report.completed = true;
        service.complete(tenant, None, campaign).await?;
        return Ok(report);
    }

    // ── refill ──────────────────────────────────────────────────────────────
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    if let Some(rule) =
        campaign_repo::find_audience_rule(&mut conn, tenant.workspace_id, campaign).await?
        && rule.enabled
        && rule.refill_trigger != "none"
    {
        report.refill_due = match rule.refill_trigger.as_str() {
            "schedule" => rule.next_refill_at.is_none_or(|at| at <= now),
            "low_water_mark" => rule
                .refill_low_water_mark
                .is_some_and(|mark| live < i64::from(mark)),
            _ => false,
        };
    }

    // ── throttled? ──────────────────────────────────────────────────────────
    let counts = send_repo::status_counts(&mut conn, tenant.workspace_id, campaign).await?;
    drop(conn);

    let has = |state: &str| {
        counts
            .iter()
            .any(|(status, count)| status == state && *count > 0)
    };
    report.throttled = has("deferred") && !has("planned");
    service
        .mark_throttled(tenant, campaign, report.throttled)
        .await?;

    Ok(report)
}

// ═════════════════════════════════════════════════════════════════════════════
// Which track a lead is on, and which step comes next on it
// ═════════════════════════════════════════════════════════════════════════════

/// One track and the ordered steps a lead standing on it walks.
#[derive(Debug, Clone)]
pub struct TrackPlan {
    /// The track — `main`, `branch` or `subsequence`, with its `on_complete`.
    pub track: sequence_repo::SequenceTrackRow,
    /// Its steps, by position.
    pub steps: Vec<sequence_repo::SequenceStepRow>,
}

impl TrackPlan {
    /// Build a plan from a track and the steps of the whole batch, keeping the
    /// ones that belong to this track.
    #[must_use]
    pub fn of(
        track: sequence_repo::SequenceTrackRow,
        steps: &[sequence_repo::SequenceStepRow],
    ) -> Self {
        let steps = steps
            .iter()
            .filter(|step| step.track_id == track.id)
            .cloned()
            .collect();
        Self { track, steps }
    }

    /// The next email step strictly after `index` on this track.
    ///
    /// Disabled steps and every non-email kind are passed over, which is the
    /// same reading the planner has always had of the main spine — a disabled
    /// step is skipped, not deleted, and `manual_task`, `wait` and the rest do
    /// not put a message on the wire.
    #[must_use]
    pub fn email_after(&self, index: i32) -> Option<&sequence_repo::SequenceStepRow> {
        self.steps
            .iter()
            .find(|step| i32::from(step.position) > index && step.enabled && step.is_email())
    }
}

/// What one tick does with one due lead.
///
/// Borrowed from the [`Itinerary`] rather than copied: the caller needs the
/// whole step row — its delay, its variants, its id — and the track row it
/// belongs to, and re-finding either by id is how the two drift apart.
#[derive(Debug, Clone, Copy)]
pub enum Advance<'a> {
    /// Send `step`, on `track`. `following` is the next email step **on that
    /// same track**, and is what dates the lead's next tick.
    Send {
        /// The track the lead is on, and the one its pointer keeps.
        track: &'a sequence_repo::SequenceTrackRow,
        /// The step to send now.
        step: &'a sequence_repo::SequenceStepRow,
        /// The step after it, if the track has one.
        following: Option<&'a sequence_repo::SequenceStepRow>,
    },
    /// The lead's own track has no step left for it.
    ///
    /// **This ends the enrolment; it does not fall back to the main spine.**
    /// `sequence_track_rejoin_only_branch` (migration 0101) permits
    /// `on_complete = 'rejoin_main'` only for `kind = 'branch'`, so a
    /// sub-sequence track is always `terminate` — entering one is a one-way
    /// move and no column records the step the lead left, so there is nowhere
    /// on the main spine to put them back that would not re-send steps they
    /// have already had. `repo::subsequence::leave` says the same thing about
    /// the manual path.
    Finish {
        /// The track that ran out.
        track: &'a sequence_repo::SequenceTrackRow,
    },
}

/// Every track the leads in one batch are standing on, with the steps of each.
///
/// # Why this is not just the main track
///
/// It used to be. The planner read `main_track` once, walked *every* due lead
/// down the main spine's step list, and wrote that track's id back through
/// [`send_repo::advance_lead`] — so a lead moved onto a sub-sequence by
/// `repo::subsequence::enter` was dragged back onto the main spine by the very
/// next tick, and received main-track steps in the meantime. The single column
/// `campaign_lead.current_track_id` was being read by nobody and overwritten by
/// everybody.
///
/// A lead walks the sequence version it entered, so its track can belong to a
/// version the campaign has since superseded. Tracks are therefore resolved by
/// id ([`sequence_repo::find_tracks`]), not by looking inside the live version.
#[derive(Debug, Clone)]
pub struct Itinerary {
    /// The live version's main spine — where an enrolment starts and where a
    /// lead with no track pointer at all is standing.
    main: TrackPlan,
    /// Every other track a lead in this batch named.
    others: BTreeMap<TrackId, TrackPlan>,
}

impl Itinerary {
    /// Start from the main spine.
    #[must_use]
    pub fn new(main: TrackPlan) -> Self {
        Self {
            main,
            others: BTreeMap::new(),
        }
    }

    /// Add a track some lead in this batch is standing on.
    pub fn add(&mut self, plan: TrackPlan) {
        if plan.track.id == self.main.track.id {
            return;
        }
        self.others.insert(plan.track.id, plan);
    }

    /// The main spine.
    #[must_use]
    pub const fn main(&self) -> &TrackPlan {
        &self.main
    }

    /// Is this track already resolved?
    #[must_use]
    pub fn holds(&self, track: TrackId) -> bool {
        track == self.main.track.id || self.others.contains_key(&track)
    }

    /// Every resolved track, main first.
    pub fn plans(&self) -> impl Iterator<Item = &TrackPlan> {
        std::iter::once(&self.main).chain(self.others.values())
    }

    /// The track this lead is standing on.
    ///
    /// `None` when the lead names a track this itinerary could not resolve.
    /// That is deliberately not "the main spine": a lead whose sub-sequence
    /// track cannot be read must not be handed the main track's step list, and
    /// the caller counts it in [`PlanTally::unresolved_track`] instead.
    ///
    /// A lead with **no** pointer at all is on the main spine, which is where
    /// `enrol_lead` puts everybody.
    #[must_use]
    pub fn for_lead(&self, current: Option<TrackId>) -> Option<&TrackPlan> {
        match current {
            None => Some(&self.main),
            Some(id) if id == self.main.track.id => Some(&self.main),
            Some(id) => self.others.get(&id),
        }
    }

    /// What to do with a lead standing at `index` on `current`.
    #[must_use]
    pub fn advance(&self, current: Option<TrackId>, index: i32) -> Option<Advance<'_>> {
        let plan = self.for_lead(current)?;
        Some(match plan.email_after(index) {
            Some(step) => Advance::Send {
                track: &plan.track,
                step,
                following: plan.email_after(i32::from(step.position)),
            },
            None => Advance::Finish { track: &plan.track },
        })
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Planning — the step that turns an enrolment into a due send
// ═════════════════════════════════════════════════════════════════════════════

/// Plan the next step for every enrolled lead that is due, and enqueue its
/// `send.email`.
///
/// # The commit boundary
///
/// One transaction **per lead**, containing all three writes that must agree:
/// the `scheduled_send` row, the variant assignment that explains which copy
/// this person gets, and the `campaign_lead` pointer that moves them off this
/// step. The `send.email` job is enqueued inside the same transaction, which is
/// the whole reason [`tp_db::queue::enqueue::enqueue`] takes an executor rather
/// than a pool: there is no instant at which a send row exists with no job to
/// run it, and none at which a job exists for a send that rolled back.
///
/// Per lead rather than per batch because `campaign_lead_one_live_sequence_idx`
/// is a real constraint that a real lead can hit — one person live in two
/// campaigns at once — and a unique violation aborts the transaction it happens
/// in. One lead's collision must not throw away the other hundred and ninety
/// nine.
///
/// # What holds a lead back, and what does not
///
/// - **An unresolved previous send.** A lead whose step is still `planned`,
///   `deferred`, `claimed` or `sending` is skipped entirely. Without this the
///   pointer would run ahead of the wire and a prospect would get step two
///   before step one.
/// - **Suppression, re-checked here.** Enrolment checked it; this checks it
///   again against the list as it stands now, because the whole point of a
///   suppression list is that the last word wins. The send handler checks a
///   third time before the socket.
/// - **The sending window.** Every instant is snapped forward to the next open
///   minute in the campaign's own zones. A campaign with no configured window
///   plans nothing, which is [`Schedule::is_empty`]'s documented reading.
/// - **The rotation.** A refusal stops the batch rather than the lead: every
///   remaining lead would get the same answer, and two hundred identical log
///   lines is not an explanation.
#[allow(
    clippy::too_many_lines,
    reason = "one lead's journey from due to enqueued is one ordered list of gates, and the order is the specification; splitting it would let a caller run the gates out of order"
)]
async fn plan_due_leads(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: &campaign_repo::CampaignRow,
    service: &CampaignService,
) -> Result<PlanTally, CampaignError> {
    let mut tally = PlanTally::default();
    let workspace = tenant.workspace_id;
    let now = ctx.now();

    // A campaign with nothing published has no step to plan. Not an error: a
    // draft holds an audience and sends to none of it.
    let Some(version) = campaign.live_sequence_version_id else {
        return Ok(tally);
    };
    let policy = service.policy(tenant, campaign.id).await?;
    let schedule = service.schedule(tenant, campaign.id).await?;
    if schedule.is_empty() {
        tally.no_window = true;
        return Ok(tally);
    }

    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    let Some(main) = sequence_repo::main_track(&mut conn, workspace, version).await? else {
        return Ok(tally);
    };
    let main_steps = sequence_repo::list_track_steps(&mut conn, workspace, main.id).await?;
    let mut itinerary = Itinerary::new(TrackPlan {
        track: main,
        steps: main_steps,
    });
    let due = send_repo::due_leads(&mut conn, workspace, campaign.id, now, LEADS_PER_TICK).await?;
    tally.considered = due.len();
    if due.is_empty() {
        return Ok(tally);
    }

    // The leads standing somewhere other than the main spine — a sub-sequence
    // they were moved onto — walk their own track's steps. Two queries for the
    // whole batch however many such tracks there are, and resolved by track id
    // so that a lead on a superseded version keeps the step list it entered.
    let off_main: Vec<TrackId> = due
        .iter()
        .filter_map(|lead| lead.current_track_id)
        .filter(|id| !itinerary.holds(*id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !off_main.is_empty() {
        let tracks = sequence_repo::find_tracks(&mut conn, workspace, &off_main).await?;
        let found: Vec<TrackId> = tracks.iter().map(|track| track.id).collect();
        let steps = sequence_repo::list_steps_for_tracks(&mut conn, workspace, &found).await?;
        for track in tracks {
            itinerary.add(TrackPlan::of(track, &steps));
        }
    }

    let lead_uuids: Vec<uuid::Uuid> = due.iter().map(|row| row.lead_id.as_uuid()).collect();
    let overrides: BTreeMap<_, _> =
        sqlx::query_as::<_, (LeadId, SequenceStepId, SequenceVariantId)>(
            "select lead_id, sequence_step_id, sequence_variant_id from variant_assignment \
          where workspace_id = $1 and campaign_id = $2 and lead_id = any($3) \
            and method = 'manual_override' and superseded_at is null",
        )
        .bind(workspace.as_uuid())
        .bind(campaign.id.as_uuid())
        .bind(&lead_uuids)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?
        .into_iter()
        .map(|(lead, step, variant)| ((lead, step), variant))
        .collect();

    let outstanding: BTreeSet<LeadId> = sqlx::query_scalar::<_, LeadId>(
        "select distinct lead_id from scheduled_send \
          where workspace_id = $1 and campaign_id = $2 and lead_id = any($3) \
            and status in ('planned','deferred','claimed','sending')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.id.as_uuid())
    .bind(&lead_uuids)
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?
    .into_iter()
    .collect();

    let facts = sqlx::query_as::<_, (LeadId, Option<String>, Option<String>)>(
        "select id, email, company_domain from lead \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&lead_uuids)
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?;
    let addresses: BTreeMap<LeadId, (Option<String>, Option<String>)> = facts
        .into_iter()
        .map(|(id, email, company)| (id, (email, company)))
        .collect();

    let esp_rules = campaign_repo::list_esp_rules(&mut conn, workspace, campaign.id).await?;
    drop(conn);

    // ── the suppression gate, one round trip for the whole batch ────────────
    let subjects: Vec<Subject> = addresses
        .iter()
        .filter_map(|(lead, (email, company))| {
            email
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(|address| Subject::lead(*lead, address, company.clone()))
        })
        .collect();
    let hits = SuppressionService::new(ctx.clone())
        .guard(&tenant.scope, workspace, &subjects, Some(campaign.id))
        .await
        .map_err(map_suppression_error)?;
    let blocked: BTreeMap<String, String> = hits
        .into_iter()
        .map(|hit| (hit.key, hit.drop_reason_code.to_owned()))
        .collect();

    // ── the mailbox snapshot the rotation picks from ────────────────────────
    let tz = parse_tz(&policy.fallback_tz)?;
    let local_day = now.with_timezone(&tz).date_naive();
    let mut pool = mailbox_snapshot(ctx, tenant, campaign.id, local_day, now).await?;
    let mut domain_used: BTreeMap<String, i32> = BTreeMap::new();
    for candidate in &pool {
        let entry = domain_used.entry(candidate.domain.clone()).or_insert(0);
        *entry = entry.saturating_add(candidate.used_today);
    }

    let rotation = RotationPolicy {
        provider_matching: policy.provider_matching,
        provider_matching_wait_minutes: policy.provider_matching_wait_minutes,
        per_domain_daily_limit: policy.per_domain_daily_limit,
        mailbox_min_gap_seconds: policy.mailbox_min_gap_seconds,
    };
    let mode = variants::Mode::parse(&policy.variant_assignment_mode).unwrap_or_default();

    // Every email step's drawable variants, read once for the batch — on every
    // track the batch touches, not just the main spine, or a lead on a
    // sub-sequence draws from an empty candidate list and is held for ever as
    // `no_variant`. A sequence has a handful of steps and a tick has up to two
    // hundred leads, so this is the difference between a few queries and a few
    // hundred.
    let mut variant_cache: BTreeMap<SequenceStepId, Vec<variants::Candidate>> = BTreeMap::new();
    {
        let mut conn = tenant.scope.acquire(ctx.pool()).await?;
        for step in itinerary
            .plans()
            .flat_map(|plan| plan.steps.iter())
            .filter(|step| step.enabled && step.is_email())
        {
            let rows = sequence_repo::list_variants(&mut conn, workspace, step.id).await?;
            variant_cache.insert(
                step.id,
                rows.iter()
                    .filter(|row| row.is_drawable())
                    .map(|row| variants::Candidate {
                        id: row.id,
                        label: row.label.clone(),
                        weight: u32::try_from(row.weight).unwrap_or(0),
                    })
                    .collect(),
            );
        }
    }
    let mut cursor = now;
    let mut woke = false;

    for lead in &due {
        // 1. Is a message for this person already in flight?
        if outstanding.contains(&lead.lead_id) {
            tally.waiting = tally.waiting.saturating_add(1);
            continue;
        }

        // 2. The suppression gate, as it stands right now.
        let key = lead.lead_id.as_uuid().to_string();
        if let Some(code) = blocked.get(&key) {
            stop_suppressed_lead(ctx, tenant, campaign.id, lead.lead_id, code, now).await?;
            tally.suppressed = tally.suppressed.saturating_add(1);
            continue;
        }

        // 3. Which track is this lead on, and which step is next **on it**?
        //
        // Its own track, not the main spine: a lead moved onto a sub-sequence
        // walks the sub-sequence's steps and keeps its pointer there.
        let Some(advance) = itinerary.advance(lead.current_track_id, lead.current_step_index)
        else {
            // The pointer names a track this tick could not read. Planning it
            // against the main spine would send a step list this person never
            // entered, so it is counted and left alone.
            tally.unresolved_track = tally.unresolved_track.saturating_add(1);
            continue;
        };
        let (track_id, step, following) = match advance {
            Advance::Send {
                track,
                step,
                following,
            } => (track.id, step, following),
            Advance::Finish { .. } => {
                // The end of this lead's own track. A sub-sequence is
                // `on_complete = 'terminate'` by construction, so this is the
                // end of the enrolment rather than a return to the main spine —
                // see [`Advance::Finish`].
                let mut conn = tenant.scope.acquire(ctx.pool()).await?;
                send_repo::terminate_lead(
                    &mut conn,
                    workspace,
                    campaign.id,
                    lead.lead_id,
                    "completed",
                    None,
                    now,
                )
                .await?;
                tally.finished = tally.finished.saturating_add(1);
                continue;
            }
        };
        let step_index = i32::from(step.position);

        // 4. Which copy does this person get?
        let candidates = variant_cache.get(&step.id).cloned().unwrap_or_default();
        let sticky_label = {
            let mut conn = tenant.scope.acquire(ctx.pool()).await?;
            sequence_repo::sticky_letter(&mut conn, workspace, campaign.id, lead.lead_id).await?
        };
        let manual = overrides.get(&(lead.lead_id, step.id)).copied();
        let Some((variant_id, draw)) = planned_variant(&candidates, manual, || {
            variants::draw(
                &candidates,
                &policy.variant_assignment_salt,
                campaign.id.as_uuid(),
                step.id,
                lead.lead_id,
                mode,
                sticky_label.as_deref(),
            )
        }) else {
            // Every variant of this step is paused. A real state, and one the
            // operator has to resolve; inventing a default would send copy
            // somebody deliberately switched off.
            tally.no_variant = tally.no_variant.saturating_add(1);
            continue;
        };

        // 5. Which mailbox?
        let recipient = addresses
            .get(&lead.lead_id)
            .and_then(|(email, _)| email.as_deref())
            .and_then(recipient_esp);
        let draw_seed = lead.lead_id.as_uuid().into_bytes();
        let sticky_mailbox = policy
            .sticky_mailbox
            .then_some(lead.pinned_mailbox_id)
            .flatten();
        let plan_age = now.signed_duration_since(lead.next_send_at.unwrap_or(lead.entered_at));
        // Provider matching is asked for only when the recipient's ESP is
        // actually known. `rotate` holds a send back for
        // `provider_matching_wait_minutes` while it looks for a matching
        // mailbox; against a recipient we could not classify there is no match
        // to find, so that hold is not a wait for something, it is a delay with
        // no possible end. Unknown recipients go out unmatched, which is what
        // `esp_matches` already decided when it refused to guess.
        let per_lead = RotationPolicy {
            provider_matching: rotation.provider_matching && recipient.is_some(),
            ..rotation
        };
        let Ok(choice) = rotate(
            &pool,
            recipient.as_deref(),
            per_lead,
            &esp_rules,
            sticky_mailbox,
            &domain_used,
            plan_age.max(Duration::zero()),
            now,
            &draw_seed,
        ) else {
            // Every remaining lead would get the same answer.
            tally.no_mailbox = true;
            break;
        };

        // 6. When?
        let earliest = lead
            .next_send_at
            .map_or(now, |at| at.max(now))
            .max(cursor)
            .checked_add_signed(jitter(&draw_seed, policy.random_extra_minutes_max))
            .unwrap_or(cursor);
        let Some(scheduled_for) = schedule.next_open(earliest) else {
            tally.no_window = true;
            break;
        };
        if campaign.ends_at.is_some_and(|end| scheduled_for >= end) {
            tally.no_window = true;
            break;
        }
        cursor = scheduled_for
            .checked_add_signed(Duration::minutes(i64::from(policy.time_gap_minutes.max(0))))
            .unwrap_or(scheduled_for);

        // 7. Commit: the send, the assignment, the pointer and the job.
        //
        // `following` came out of the same track as `step`, so a lead on a
        // sub-sequence is dated by the sub-sequence's next delay.
        let next_due = following.and_then(|next| due_after(&schedule, scheduled_for, next));

        let send = send_repo::NewScheduledSend {
            id: ScheduledSendId::new(),
            kind: "campaign_step".to_owned(),
            campaign_id: Some(campaign.id),
            lead_id: Some(lead.lead_id),
            step_index: Some(step_index),
            variant_id: Some(variant_id),
            thread_id: None,
            mailbox_id: choice.mailbox_id,
            mailbox_alias_id: None,
            priority: SEND_PRIORITY,
            scheduled_for,
            max_attempts: 3,
        };
        let assignment = draw.map(|draw| {
            assignment_row(
                &draw,
                step.id,
                lead.lead_id,
                &policy.variant_assignment_salt,
                now,
            )
        });
        let job = send_job(
            campaign.workspace_id,
            campaign.id,
            send.id,
            choice.mailbox_id,
            scheduled_for,
        );

        let campaign_lead = lead.id;
        let campaign_key = campaign.id;
        let step_id = step.id;
        // The step's own version, not the campaign's live one. They are the
        // same for the main spine, and they are not for a lead walking a
        // sub-sequence track that belongs to a version this campaign has since
        // superseded — `variant_assignment.sequence_version_id` is the record
        // of which version's copy this person was drawn against, so it has to
        // be the version the step came from.
        let step_version = step.sequence_version_id;
        let outcome = tp_db::scoped_transaction(ctx.pool(), &tenant.scope, move |conn| {
            let send = send.clone();
            let assignment = assignment.clone();
            let job = job.clone();
            Box::pin(async move {
                let placed = send_repo::plan(conn, workspace, &send).await?;
                if placed.is_some() {
                    if let Some(assignment) = assignment {
                        sequence_repo::record_variant_assignment(
                            conn,
                            workspace,
                            campaign_key,
                            step_version,
                            &assignment,
                            None,
                            now,
                        )
                        .await?;
                    }
                    enqueue(&mut *conn, &job).await?;
                }
                send_repo::advance_lead(
                    conn,
                    workspace,
                    campaign_lead,
                    track_id,
                    Some(step_id),
                    step_index,
                    next_due,
                )
                .await?;
                Ok(placed.is_some())
            })
        })
        .await;

        match outcome {
            Ok(true) => {
                tally.planned = tally.planned.saturating_add(1);
                spend(&mut pool, &mut domain_used, choice.mailbox_id);
                woke = true;
            }
            Ok(false) => tally.duplicate = tally.duplicate.saturating_add(1),
            // `campaign_lead_one_live_sequence_idx` is unique on `lead_id`
            // where `state = 'in_sequence'`: this person is already walking
            // another campaign's sequence. The whole transaction rolled back,
            // so no send was placed and no job was queued.
            Err(DbError::Conflict { ref constraint })
                if constraint.contains("one_live_sequence") =>
            {
                tally.live_elsewhere = tally.live_elsewhere.saturating_add(1);
            }
            Err(error) => return Err(CampaignError::Db(error)),
        }
    }

    if woke {
        let mut conn = tenant.scope.acquire(ctx.pool()).await?;
        let _ = tp_db::queue::notify::wake(&mut *conn, SEND_EMAIL_KIND, true, now, now).await;
    }

    Ok(tally)
}

// A manual choice already has an audit row. A paused choice must wait for an
// operator instead of silently substituting another message for the same lead.
fn planned_variant(
    candidates: &[variants::Candidate],
    manual: Option<SequenceVariantId>,
    draw: impl FnOnce() -> Option<variants::Draw>,
) -> Option<(SequenceVariantId, Option<variants::Draw>)> {
    match manual {
        Some(id) => candidates
            .iter()
            .any(|candidate| candidate.id == id)
            .then_some((id, None)),
        None => draw().map(|choice| (choice.variant_id, Some(choice))),
    }
}

/// The `send.email` job for one planned send.
///
/// Split out so the queue contract — kind, tenancy, lock key, dedupe key, the
/// instant, and the fact that the payload is identifiers only — is assertable
/// without a database.
///
/// * `lock_key` is `mailbox:<uuid>`, the convention `0060_queue_job.sql` names,
///   so two sends from one mailbox never open two sockets at once and the
///   minimum-gap term means something.
/// * `dedupe_key` is `send.email:<scheduled_send_id>`, so a re-plan of the same
///   outbox row collapses onto the queued job instead of adding a second.
#[must_use]
pub fn send_job(
    workspace: tp_domain::ids::WorkspaceId,
    campaign: CampaignId,
    send: ScheduledSendId,
    mailbox: MailboxId,
    scheduled_for: DateTime<Utc>,
) -> Enqueue {
    Enqueue::new(SEND_EMAIL_KIND, scheduled_for)
        .for_workspace(workspace)
        .locked_on(format!("mailbox:{mailbox}"))
        .deduped_on(format!("{SEND_EMAIL_KIND}:{send}"))
        .at(scheduled_for)
        .with_payload(serde_json::json!(SendEmailPayload {
            scheduled_send_id: send,
            campaign_id: campaign,
            mailbox_id: mailbox,
        }))
}

/// Take one slot off the in-memory snapshot after a pick.
///
/// The authoritative decrement happens inside the claim, against
/// `mailbox_daily`. This is the batch's own view, so that planning two hundred
/// leads in one pass does not hand every one of them to the mailbox that looked
/// emptiest at the top of the loop.
fn spend(
    pool: &mut [RotationCandidate],
    domain_used: &mut BTreeMap<String, i32>,
    picked: MailboxId,
) {
    for candidate in pool.iter_mut() {
        if candidate.id == picked {
            candidate.used_today = candidate.used_today.saturating_add(1);
            candidate.last_send_at = None;
            let entry = domain_used.entry(candidate.domain.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            return;
        }
    }
}

/// Stop a lead the suppression list refuses, and withdraw anything queued for
/// it.
///
/// `unsubscribed` is a state of its own rather than a `stopped` with a reason,
/// because "they asked us to stop" and "we stopped them" are different facts
/// and the funnel counts them separately.
async fn stop_suppressed_lead(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
    lead: LeadId,
    drop_reason: &str,
    now: DateTime<Utc>,
) -> Result<(), CampaignError> {
    let workspace = tenant.workspace_id;
    let unsubscribed = drop_reason == "SUPPRESSED_UNSUB";
    let (state, code, skip) = if unsubscribed {
        (
            "unsubscribed",
            None,
            send_repo::SkipReason::LeadUnsubscribed,
        )
    } else {
        (
            "stopped",
            Some(drop_reason),
            send_repo::SkipReason::Suppressed,
        )
    };
    let code = code.map(str::to_owned);
    tp_db::scoped_transaction(ctx.pool(), &tenant.scope, move |conn| {
        let code = code.clone();
        Box::pin(async move {
            send_repo::terminate_lead(conn, workspace, campaign, lead, state, code.as_deref(), now)
                .await?;
            send_repo::cancel_pending_for_lead(conn, workspace, campaign, lead, skip).await?;
            Ok(())
        })
    })
    .await?;
    Ok(())
}

/// When the step after this one falls due.
///
/// `sending_days` is the honest unit and the default: "wait 3 days" on a
/// weekdays-only campaign started on a Thursday means the following Tuesday.
/// `calendar_days` is plain arithmetic. Either way the result is snapped
/// forward to an open minute, so a delay never lands a send outside the window.
#[must_use]
pub fn due_after(
    schedule: &Schedule,
    from: DateTime<Utc>,
    step: &sequence_repo::SequenceStepRow,
) -> Option<DateTime<Utc>> {
    let base = if step.counts_sending_days() {
        let days = u32::try_from(step.delay_days.max(0)).unwrap_or(0);
        let day = schedule.advance_sending_days(from, days)?;
        day.checked_add_signed(Duration::minutes(
            i64::from(step.delay_hours.max(0))
                .saturating_mul(60)
                .saturating_add(i64::from(step.delay_minutes.max(0))),
        ))?
    } else {
        from.checked_add_signed(Duration::minutes(step.delay_minutes_total().max(0)))?
    };
    schedule.next_open(base)
}

/// The recipient's ESP family, as far as the address alone can say.
///
/// **This is a partial answer and says so.** `classify_host` reads a table of
/// *MX* suffixes, so it recognises an address host only when the two coincide —
/// `@outlook.com` and `@yahoo.com` classify, `@gmail.com` and every custom
/// domain do not, because the fact that decides those is the domain's MX and
/// resolving it is a DNS round trip per lead that this planner does not make.
/// `None` is therefore the common answer, and it is the safe one:
/// [`crate::services::sending::rotate`] treats an unknown recipient as matching
/// nothing rather than guessing, and the caller drops the matching requirement
/// instead of waiting for a match that cannot arrive.
///
/// A gateway (`is_matchable() == false`) is also `None`: the mailbox behind
/// Mimecast could be anything, and pairing a sender with the gateway in front
/// of it is not a match.
#[must_use]
pub fn recipient_esp(email: &str) -> Option<String> {
    let host = email.rsplit('@').next()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let family = classify_host(&host)?;
    family.is_matchable().then(|| family.as_str().to_owned())
}

/// The sending mailbox's ESP family, from the credential kind it connects with.
///
/// A Google-OAuth mailbox is on Google whatever its domain says, and a
/// `microsoft_oauth` one is on Microsoft. A plain IMAP/SMTP mailbox tells us
/// only its own host, so it is classified the same way a recipient is and comes
/// back `None` when that says nothing — which is the honest answer and the one
/// that keeps `esp_matches` from pairing two unknowns.
#[must_use]
pub fn sender_esp(provider: &str, domain: &str) -> Option<String> {
    match provider {
        "google_oauth" | "google_app_password" => Some(EspFamily::Google.as_str().to_owned()),
        "microsoft_oauth" => Some(EspFamily::Microsoft.as_str().to_owned()),
        _ => {
            let family = classify_host(&domain.trim().to_ascii_lowercase())?;
            family.is_matchable().then(|| family.as_str().to_owned())
        }
    }
}

/// Every mailbox this campaign may send from, as the rotation sees it.
///
/// One statement. `usable` is computed in SQL rather than reassembled in Rust
/// so that "attached, enabled, eligible, connected, not retired, not cooling"
/// is one expression a reader can check against the columns it names.
async fn mailbox_snapshot(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
    local_day: chrono::NaiveDate,
    now: DateTime<Utc>,
) -> Result<Vec<RotationCandidate>, CampaignError> {
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    let rows = sqlx::query_as::<
        _,
        (
            MailboxId,
            String,
            String,
            i16,
            i32,
            i32,
            Option<DateTime<Utc>>,
            bool,
        ),
    >(
        "select cm.mailbox_id, \
                coalesce(lower(split_part(m.email, '@', 2)), '') as domain, \
                m.provider, \
                cm.weight, \
                m.daily_campaign_limit, \
                coalesce(md.campaign_sent, 0) as used_today, \
                (select max(s.sent_at) from scheduled_send s \
                  where s.workspace_id = cm.workspace_id and s.mailbox_id = cm.mailbox_id \
                    and s.status = 'sent') as last_send_at, \
                coalesce(cm.enabled and cm.eligible and m.enabled_for_campaigns \
                         and m.retired_at is null \
                         and (m.cooling_until is null or m.cooling_until <= $4) \
                         and m.status = 'active', false) as usable \
           from campaign_mailbox cm \
           join mailbox m on m.id = cm.mailbox_id and m.workspace_id = cm.workspace_id \
           left join mailbox_daily md \
                  on md.mailbox_id = cm.mailbox_id and md.local_day = $3 \
          where cm.workspace_id = $1 and cm.campaign_id = $2 \
          order by cm.mailbox_id",
    )
    .bind(tenant.workspace_id.as_uuid())
    .bind(campaign.as_uuid())
    .bind(local_day)
    .bind(now)
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?;

    Ok(rows
        .into_iter()
        .map(
            |(id, domain, provider, weight, daily_limit, used_today, last_send_at, usable)| {
                RotationCandidate {
                    esp: sender_esp(&provider, &domain),
                    id,
                    domain,
                    weight,
                    daily_limit,
                    used_today,
                    last_send_at,
                    usable,
                }
            },
        )
        .collect())
}

/// When the next scheduled refill of an evergreen campaign is due, `hourly` or
/// `daily` from now.
#[must_use]
pub fn next_refill_at(
    interval: &str,
    from: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let step = match interval {
        "hourly" => Duration::hours(1),
        "daily" => Duration::days(1),
        _ => return None,
    };
    from.checked_add_signed(step)
}

/// Whether this campaign keeps pulling matching leads.
async fn has_open_refill(
    ctx: &AppCtx,
    tenant: &Tenant,
    campaign: CampaignId,
) -> Result<bool, crate::services::campaign::CampaignError> {
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    let rule = campaign_repo::find_audience_rule(&mut conn, tenant.workspace_id, campaign).await?;
    Ok(rule.is_some_and(|rule| rule.enabled && rule.refill_trigger != "none"))
}

/// Whether a refill's held fraction is high enough to hold the whole thing.
///
/// design-ux-flows §2.8.10: individual held leads never block a refill; the
/// **share** of them does. A refill where 40% of the candidates cannot be
/// personalised is a data problem the operator should see before forty thousand
/// half-empty emails go out.
#[must_use]
pub fn refill_should_hold(tally: campaign_repo::RefillTally, threshold: f64) -> bool {
    let considered = tally.admitted.saturating_add(tally.held);
    if considered <= 0 {
        return false;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a share of a lead count; the imprecision above 2^53 leads is not what this decides on"
    )]
    let fraction = tally.held as f64 / considered as f64;
    fraction > threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_copy_survives_planning_and_waits_when_disabled() {
        let pinned = SequenceVariantId::new();
        let other = SequenceVariantId::new();
        let candidates = [variants::Candidate {
            id: pinned,
            label: "B".to_owned(),
            weight: 50,
        }];
        let draw = || {
            Some(variants::Draw {
                variant_id: other,
                label: "A".to_owned(),
                method: "deterministic_hash",
                digest: vec![0; 32],
                bucket: 42,
            })
        };
        assert!(
            planned_variant(&candidates, Some(pinned), draw)
                .is_some_and(|(id, assignment)| id == pinned && assignment.is_none())
        );
        assert!(planned_variant(&[], Some(pinned), draw).is_none());
        assert!(
            planned_variant(&candidates, None, draw)
                .is_some_and(|(id, assignment)| id == other && assignment.is_some())
        );
    }

    #[test]
    fn a_tick_that_changed_nothing_reports_a_noop() {
        assert!(TickReport::default().is_noop());
        assert!(
            !TickReport {
                started: true,
                ..TickReport::default()
            }
            .is_noop()
        );
    }

    #[test]
    fn the_kind_is_stable() {
        assert_eq!(CampaignTickHandler.kind(), KIND);
        assert_eq!(KIND, "campaign.tick");
    }

    #[test]
    fn a_scheduled_refill_advances_by_its_interval() {
        let from = chrono::DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z")
            .expect("valid")
            .with_timezone(&chrono::Utc);
        assert_eq!(
            next_refill_at("hourly", from).map(|at| at.to_rfc3339()),
            Some("2026-01-05T10:00:00+00:00".to_owned())
        );
        assert_eq!(
            next_refill_at("daily", from).map(|at| at.to_rfc3339()),
            Some("2026-01-06T09:00:00+00:00".to_owned())
        );
        assert_eq!(next_refill_at("weekly", from), None);
    }

    #[test]
    fn a_few_held_leads_never_hold_the_whole_refill() {
        // The property from design-ux-flows §2.8.10: one lead missing
        // {{company}} must not stop 39,900 others going out.
        let tally = campaign_repo::RefillTally {
            candidates: 1_000,
            admitted: 990,
            held: 10,
            excluded: 0,
        };
        assert!(!refill_should_hold(tally, 0.25));
    }

    #[test]
    fn a_refill_where_most_leads_are_unusable_holds() {
        let tally = campaign_repo::RefillTally {
            candidates: 1_000,
            admitted: 600,
            held: 400,
            excluded: 0,
        };
        assert!(refill_should_hold(tally, 0.25));
    }

    #[test]
    fn an_empty_refill_does_not_hold_on_a_division_by_zero() {
        let tally = campaign_repo::RefillTally::default();
        assert!(!refill_should_hold(tally, 0.25));
    }

    #[test]
    fn excluded_leads_do_not_count_towards_the_held_fraction() {
        // Someone who unsubscribed is not a data-quality problem, and counting
        // them would make a clean list look broken.
        let tally = campaign_repo::RefillTally {
            candidates: 1_000,
            admitted: 100,
            held: 20,
            excluded: 880,
        };
        assert!(!refill_should_hold(tally, 0.25));
    }
}
