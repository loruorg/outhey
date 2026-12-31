//! Sub-sequence membership: which track a lead is walking, and the statements
//! that move it from one to another.
//!
//! The sub-sequence *record* (name, limits, re-entry policy) and its triggers
//! are read by [`crate::repo::sequence`]. This module owns the part that is
//! actually dangerous — moving a person between step lists — because that is
//! where a mistake sends the same prospect two sequences at once.
//!
//! # A lead is in exactly one track, structurally
//!
//! Four independent facts, none of which is a code convention:
//!
//! 1. `campaign_lead.current_track_id` is a **single column**. There is no
//!    membership table that could hold two rows, so "in two tracks" is not a
//!    state this schema can represent.
//! 2. `campaign_lead_key` is unique on `(campaign_id, lead_id)`: one enrolment
//!    row per person per campaign.
//! 3. `campaign_lead_one_live_sequence_idx` is unique on `lead_id` where
//!    `state = 'in_sequence'`: one *live* sequence per person across every
//!    campaign in the workspace.
//! 4. [`enter`] is a **compare-and-swap** — `where current_track_id is distinct
//!    from <target>`. Two concurrent requests moving the same lead produce one
//!    update and one zero-row no-op, so the second caller is told the lead was
//!    already there rather than moving it a second time.
//!
//! The remaining way to send two sequences is not a second membership at all:
//! it is a `scheduled_send` already `planned` against the step the lead is
//! leaving. [`enter`] cancels those in the same statement batch, inside the
//! caller's transaction, with `skip_reason = 'step_removed'`. Without that the
//! old track's queued follow-up and the new track's first step both go out and
//! the invariant above is satisfied while the prospect still gets two emails.
//!
//! # Which track, for which lead
//!
//! `sequence_track_subsequence_idx` is unique on
//! `(sequence_version_id, subsequence_id)`: one track per sub-sequence *per
//! version*. A lead walks the version it entered
//! (`campaign_lead.entered_sequence_version_id`), so the target track is
//! resolved **per lead**, by joining the track on that lead's own version. A
//! lead whose entered version predates the sub-sequence simply does not match
//! and is reported as skipped — it is not silently moved onto another version's
//! track, which would make "what did we send this person" unanswerable.
//!
//! # Leaving is terminal, because the schema says so
//!
//! `sequence_track_rejoin_only_branch` permits `on_complete = 'rejoin_main'`
//! only for `kind = 'branch'`. A `subsequence` track is therefore always
//! `terminate`: entering one is a one-way move, and there is no column
//! recording the step the lead left. [`leave`] consequently stops the lead
//! rather than pretending it can put them back where they were — see its
//! documentation.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, query, query_as, query_scalar};
use tp_domain::ids::{
    CampaignId, LeadId, LeadLabelId, SubsequenceId, ThreadId, TrackId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// The `drop_reason` code stamped on a lead taken out of a sub-sequence.
///
/// One of the seeded codes in `0090_lead_extensions_lookup.sql`; the column is
/// `references drop_reason(code) on delete restrict`, so an invented string is
/// a foreign-key failure rather than a stored lie.
pub const REMOVAL_REASON: &str = "CANCELLED";

/// The `scheduled_send.skip_reason` used when a queued step is cancelled
/// because the lead left the track that step belongs to.
///
/// `step_removed` is the closest member of the closed vocabulary in
/// `0111_scheduled_send.sql`, and it is true: from that lead's point of view
/// the step it was waiting on is no longer on its path.
pub const CANCELLED_SEND_REASON: &str = "step_removed";

/// One membership row, as the sub-sequence surface needs it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MemberRow {
    /// The lead.
    pub lead_id: LeadId,
    /// `pending` | `in_sequence` | `paused` | `completed` | `stopped` | …
    pub state: String,
    /// The track this lead is walking. `None` when it has not started.
    pub current_track_id: Option<TrackId>,
    /// Position within that track.
    pub current_step_index: i32,
    /// When the lead joined the campaign.
    pub entered_at: DateTime<Utc>,
    /// When the membership last changed — the moment it entered this track.
    pub updated_at: DateTime<Utc>,
    /// The next planned send, when there is one.
    pub next_send_at: Option<DateTime<Utc>>,
}

/// What a move did, per lead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Move {
    /// Leads whose `current_track_id` this call actually changed.
    pub moved: Vec<LeadId>,
    /// Leads the statement did not match, with the reason it did not.
    ///
    /// Reported rather than counted: "9 of 10 moved" without saying which one
    /// and why is the shape of answer that makes an operator re-run the whole
    /// batch.
    pub skipped: Vec<Skip>,
    /// Queued sends cancelled so the old track cannot deliver after the move.
    pub sends_cancelled: u64,
}

/// One lead that was not moved, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    /// The lead.
    pub lead_id: LeadId,
    /// A closed, machine-readable reason.
    pub reason: SkipReason,
}

/// Why a lead was not moved.
///
/// A closed enum rather than a string: every one of these is a different thing
/// for an operator to do next, and a free-text reason cannot be branched on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The lead is not in this campaign at all.
    NotEnrolled,
    /// It is already walking this sub-sequence. The move is a no-op, not a
    /// failure — a retried request lands here.
    AlreadyInTrack,
    /// The lead's enrolment has finished: `stopped`, `bounced`,
    /// `unsubscribed` or `failed`. Moving it would restart sending to someone
    /// the campaign has already stopped sending to.
    Terminal,
    /// The sub-sequence has no track in the sequence version this lead
    /// entered, so it has no steps this lead could walk.
    NoTrackInLeadVersion,
    /// The lead is `in_sequence` in a different campaign.
    ///
    /// `campaign_lead_one_live_sequence_idx` would refuse the write. Refusing
    /// it here, per lead, keeps one ineligible person from failing a batch of
    /// a thousand.
    LiveInAnotherCampaign,
}

impl SkipReason {
    /// The wire form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotEnrolled => "not_enrolled",
            Self::AlreadyInTrack => "already_in_track",
            Self::Terminal => "enrolment_is_terminal",
            Self::NoTrackInLeadVersion => "no_track_in_lead_version",
            Self::LiveInAnotherCampaign => "live_in_another_campaign",
        }
    }

    /// One sentence an operator can act on.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::NotEnrolled => "this lead is not in the campaign. Add it to the campaign first.",
            Self::AlreadyInTrack => {
                "this lead is already walking this sub-sequence; nothing changed."
            }
            Self::Terminal => {
                "this lead's enrolment has ended (stopped, bounced, unsubscribed or failed). \
                 Moving it into a sub-sequence would resume sending to somebody the campaign \
                 has already stopped."
            }
            Self::NoTrackInLeadVersion => {
                "this lead entered a sequence version that has no track for this sub-sequence, \
                 so there are no steps for it to walk. Leads that entered later are unaffected."
            }
            Self::LiveInAnotherCampaign => {
                "this lead is mid-sequence in another campaign. One person walks one sequence \
                 at a time; stop the other campaign for this lead first."
            }
        }
    }
}

/// The candidacy of one lead, as a single query can see it.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Candidate {
    lead_id: LeadId,
    state: String,
    current_track_id: Option<TrackId>,
    target_track_id: Option<TrackId>,
    live_elsewhere: bool,
}

/// Enrolment states a lead can be moved *out of* into a sub-sequence.
///
/// `pending` and `in_sequence` are the live ones; `paused` and `completed`
/// are included because a sub-sequence is precisely the thing that restarts a
/// conversation with somebody the main track has finished with. The terminal
/// four — `stopped`, `bounced`, `unsubscribed`, `failed` — are not, and
/// [`SkipReason::Terminal`] says so out loud.
const MOVABLE_STATES: &[&str] = &["pending", "in_sequence", "paused", "completed", "replied"];

/// Resolve the track each named lead would move into, and why it might not.
///
/// One statement, so the answer is consistent: the candidate set, its current
/// track, its target track and its cross-campaign liveness all come from the
/// same snapshot.
async fn candidates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
    leads: &[LeadId],
) -> Result<Vec<Candidate>, DbError> {
    let ids: Vec<Uuid> = leads.iter().map(LeadId::as_uuid).collect();
    query_as::<_, Candidate>(
        "select cl.lead_id, \
                cl.state, \
                cl.current_track_id, \
                t.id as target_track_id, \
                exists ( \
                    select 1 from campaign_lead other \
                     where other.workspace_id = cl.workspace_id \
                       and other.lead_id = cl.lead_id \
                       and other.campaign_id <> cl.campaign_id \
                       and other.state = 'in_sequence' \
                ) as live_elsewhere \
           from campaign_lead cl \
           left join sequence_track t \
                  on t.workspace_id = cl.workspace_id \
                 and t.subsequence_id = $4 \
                 and t.sequence_version_id = cl.entered_sequence_version_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 and cl.lead_id = any($3)",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&ids)
    .bind(subsequence.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move leads onto a sub-sequence's track.
///
/// Run inside the caller's transaction: the cancellation of the old track's
/// queued sends and the move itself are one change, and a crash between them
/// leaves a lead on the new track with the old track's email still in the
/// outbox.
///
/// The write is a compare-and-swap (`current_track_id is distinct from`), so it
/// is idempotent: a retried request moves nobody a second time and reports
/// [`SkipReason::AlreadyInTrack`].
pub async fn enter(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
    leads: &[LeadId],
    now: DateTime<Utc>,
) -> Result<Move, DbError> {
    let mut outcome = Move::default();
    if leads.is_empty() {
        return Ok(outcome);
    }

    let found = candidates(conn, workspace, campaign, subsequence, leads).await?;
    let mut eligible: Vec<Uuid> = Vec::with_capacity(found.len());

    for candidate in &found {
        let reason = if !MOVABLE_STATES.contains(&candidate.state.as_str()) {
            Some(SkipReason::Terminal)
        } else if candidate.target_track_id.is_none() {
            Some(SkipReason::NoTrackInLeadVersion)
        } else if candidate.current_track_id.is_some()
            && candidate.current_track_id == candidate.target_track_id
        {
            Some(SkipReason::AlreadyInTrack)
        } else if candidate.live_elsewhere {
            Some(SkipReason::LiveInAnotherCampaign)
        } else {
            None
        };
        match reason {
            Some(reason) => outcome.skipped.push(Skip {
                lead_id: candidate.lead_id,
                reason,
            }),
            None => eligible.push(candidate.lead_id.as_uuid()),
        }
    }

    // Leads the campaign has never heard of produce no row at all.
    for lead in leads {
        if !found.iter().any(|candidate| candidate.lead_id == *lead) {
            outcome.skipped.push(Skip {
                lead_id: *lead,
                reason: SkipReason::NotEnrolled,
            });
        }
    }

    if eligible.is_empty() {
        return Ok(outcome);
    }

    // Cancel first. A send still `planned` against the step being left is the
    // one way a lead in exactly one track still receives two sequences, and it
    // must not survive this transaction.
    outcome.sends_cancelled = query(
        "update scheduled_send \
            set status = 'skipped', skip_reason = $4, resolved_at = $5, \
                resolution_source = 'operator_cancel' \
          where workspace_id = $1 and campaign_id = $2 and lead_id = any($3) \
            and kind = 'campaign_step' and status = 'planned'",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&eligible)
    .bind(CANCELLED_SEND_REASON)
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    // The compare-and-swap. `current_track_id is distinct from t.id` is what
    // makes a concurrent duplicate match zero rows instead of enrolling twice;
    // `returning` reports what actually changed rather than what was asked for.
    let moved: Vec<(Uuid,)> = query_as(
        "update campaign_lead cl \
            set current_track_id = t.id, \
                current_step_id = null, \
                current_step_index = 0, \
                state = 'in_sequence', \
                stop_reason_code = null, \
                completed_at = null, \
                added_via = 'subsequence', \
                next_send_at = $5, \
                updated_at = $5 \
           from sequence_track t \
          where t.workspace_id = cl.workspace_id \
            and t.subsequence_id = $4 \
            and t.sequence_version_id = cl.entered_sequence_version_id \
            and cl.workspace_id = $1 and cl.campaign_id = $2 and cl.lead_id = any($3) \
            and cl.current_track_id is distinct from t.id \
          returning cl.lead_id",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&eligible)
    .bind(subsequence.as_uuid())
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;

    let moved_ids: Vec<LeadId> = moved
        .iter()
        .map(|(id,)| LeadId::from_uuid(*id))
        .collect::<Vec<_>>();
    for lead in eligible.iter().map(|id| LeadId::from_uuid(*id)) {
        if !moved_ids.contains(&lead) {
            // Somebody else moved it between the read and the write. That is
            // the CAS doing its job, and it is `already_in_track`, not an error.
            outcome.skipped.push(Skip {
                lead_id: lead,
                reason: SkipReason::AlreadyInTrack,
            });
        }
    }
    outcome.moved = moved_ids;
    Ok(outcome)
}

/// Take leads out of a sub-sequence.
///
/// **This stops them; it does not put them back on the main track.**
/// `sequence_track_rejoin_only_branch` allows `rejoin_main` only for a
/// `branch`, so a `subsequence` track is always `terminate` and there is no
/// column anywhere recording the step the lead left. Returning them to the
/// main track would therefore mean restarting it from position zero and
/// re-sending every step they have already had. The honest terminal is
/// `stopped` with [`REMOVAL_REASON`], and their queued sends are cancelled with
/// it.
///
/// Only leads actually on this sub-sequence's track are touched, so a lead that
/// has already been moved elsewhere is left alone.
pub async fn leave(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
    leads: &[LeadId],
    now: DateTime<Utc>,
) -> Result<Move, DbError> {
    let mut outcome = Move::default();
    if leads.is_empty() {
        return Ok(outcome);
    }
    let ids: Vec<Uuid> = leads.iter().map(LeadId::as_uuid).collect();

    outcome.sends_cancelled = query(
        "update scheduled_send s \
            set status = 'skipped', skip_reason = $5, resolved_at = $6, \
                resolution_source = 'operator_cancel' \
          where s.workspace_id = $1 and s.campaign_id = $2 and s.lead_id = any($3) \
            and s.kind = 'campaign_step' and s.status = 'planned' \
            and exists ( \
                select 1 from campaign_lead cl \
                  join sequence_track t on t.id = cl.current_track_id \
                 where cl.workspace_id = s.workspace_id \
                   and cl.campaign_id = s.campaign_id \
                   and cl.lead_id = s.lead_id \
                   and t.subsequence_id = $4 \
            )",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&ids)
    .bind(subsequence.as_uuid())
    .bind(CANCELLED_SEND_REASON)
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    let removed: Vec<(Uuid,)> = query_as(
        "update campaign_lead cl \
            set state = 'stopped', \
                stop_reason_code = $5, \
                current_track_id = null, \
                current_step_id = null, \
                next_send_at = null, \
                completed_at = $6, \
                updated_at = $6 \
           from sequence_track t \
          where t.id = cl.current_track_id \
            and t.subsequence_id = $4 \
            and cl.workspace_id = $1 and cl.campaign_id = $2 and cl.lead_id = any($3) \
          returning cl.lead_id",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&ids)
    .bind(subsequence.as_uuid())
    .bind(REMOVAL_REASON)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;

    outcome.moved = removed.iter().map(|(id,)| LeadId::from_uuid(*id)).collect();
    for lead in leads {
        if !outcome.moved.contains(lead) {
            outcome.skipped.push(Skip {
                lead_id: *lead,
                reason: SkipReason::NotEnrolled,
            });
        }
    }
    Ok(outcome)
}

/// A page of the leads currently walking one sub-sequence.
///
/// Keyset-ordered by `(entered_at, lead_id)` — `campaign_lead_lead_idx` covers
/// the tenant prefix and `lead_id` makes the order total.
pub async fn members(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
    after: Option<(DateTime<Utc>, LeadId)>,
    limit: i64,
) -> Result<Vec<MemberRow>, DbError> {
    let (after_at, after_id) = match after {
        Some((at, id)) => (Some(at), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, MemberRow>(
        "select cl.lead_id, cl.state, cl.current_track_id, cl.current_step_index, \
                cl.entered_at, cl.updated_at, cl.next_send_at \
           from campaign_lead cl \
           join sequence_track t on t.id = cl.current_track_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 and t.subsequence_id = $3 \
            and ($4::timestamptz is null or (cl.entered_at, cl.lead_id) > ($4, $5)) \
          order by cl.entered_at asc, cl.lead_id asc limit $6",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(subsequence.as_uuid())
    .bind(after_at)
    .bind(after_id)
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many leads are on this sub-sequence's track right now.
pub async fn member_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
) -> Result<i64, DbError> {
    query_scalar::<_, i64>(
        "select count(*) from campaign_lead cl \
           join sequence_track t on t.id = cl.current_track_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 and t.subsequence_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(subsequence.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Everything the trigger rules need to decide about one lead.
///
/// Read in one statement rather than one per rule: a campaign with fifty
/// thousand leads and four triggers must not become two hundred thousand
/// queries.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LeadFactsRow {
    /// The lead.
    pub lead_id: LeadId,
    /// Enrolment state.
    pub state: String,
    /// The track it is on now, if any.
    pub current_track_id: Option<TrackId>,
    /// Whether it has ever opened.
    pub opened: bool,
    /// Whether it has ever clicked.
    pub clicked: bool,
    /// Whether it has ever replied.
    pub replied: bool,
    /// Its most recent thread in this campaign.
    pub thread_id: Option<ThreadId>,
    /// The label on that thread.
    pub label_id: Option<LeadLabelId>,
    /// `ai` | `rule` | `human` | `deterministic`. A human label is never
    /// "unsure", whatever the model thought.
    pub label_set_by: Option<String>,
    /// `labelled` | `abstained` | `overridden` on the live classification.
    pub classification_outcome: Option<String>,
    /// `deterministic` | `rule` | `model` | `human`.
    pub classification_stage: Option<String>,
    /// Whether the model's evidence span was found in the message. A model
    /// result with an unverified span is a hallucination candidate.
    pub evidence_verified: Option<bool>,
    /// Why the classifier abstained, when it did.
    pub abstain_reason: Option<String>,
    /// The text of the newest inbound message on that thread, for phrase rules.
    pub reply_text: Option<String>,
}

/// Read the trigger facts for a set of leads in one campaign.
///
/// `leads` empty means "every enrolled lead", bounded by `limit`.
pub async fn lead_facts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    leads: &[LeadId],
    limit: i64,
) -> Result<Vec<LeadFactsRow>, DbError> {
    let ids: Vec<Uuid> = leads.iter().map(LeadId::as_uuid).collect();
    query_as::<_, LeadFactsRow>(
        "select cl.lead_id, \
                cl.state, \
                cl.current_track_id, \
                (cl.first_opened_at is not null)  as opened, \
                (cl.first_clicked_at is not null) as clicked, \
                (cl.first_replied_at is not null) as replied, \
                th.id                as thread_id, \
                th.label_id          as label_id, \
                th.label_set_by      as label_set_by, \
                c.outcome::text      as classification_outcome, \
                c.stage              as classification_stage, \
                c.evidence_verified  as evidence_verified, \
                c.abstain_reason     as abstain_reason, \
                m.body_text          as reply_text \
           from campaign_lead cl \
           left join lateral ( \
                select t.id, t.label_id, t.label_set_by \
                  from thread t \
                 where t.workspace_id = cl.workspace_id \
                   and t.campaign_id = cl.campaign_id \
                   and t.lead_id = cl.lead_id \
                   and t.deleted_at is null \
                 order by t.last_inbound_at desc nulls last, t.id desc \
                 limit 1 \
           ) th on true \
           left join classification c \
                  on c.workspace_id = cl.workspace_id \
                 and c.thread_id = th.id \
                 and c.superseded_at is null \
           left join lateral ( \
                select msg.body_text \
                  from message msg \
                 where msg.workspace_id = cl.workspace_id \
                   and msg.thread_id = th.id \
                   and msg.direction = 'inbound' \
                 order by msg.occurred_at desc \
                 limit 1 \
           ) m on true \
          where cl.workspace_id = $1 and cl.campaign_id = $2 \
            and (cardinality($3::uuid[]) = 0 or cl.lead_id = any($3)) \
          order by cl.entered_at asc, cl.lead_id asc \
          limit $4",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(&ids)
    .bind(limit.clamp(1, 5_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Put threads on the `Needs you` rail.
///
/// The destination for a lead a trigger *would* have branched had the
/// classifier been sure. `thread_needs_you_idx` is the index the rail reads, so
/// this is the same queue an operator already empties — the abstain path does
/// not invent a second review surface nobody looks at.
pub async fn flag_for_review(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    threads: &[ThreadId],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if threads.is_empty() {
        return Ok(0);
    }
    let ids: Vec<Uuid> = threads.iter().map(ThreadId::as_uuid).collect();
    Ok(query(
        "update thread set needs_you = true, updated_at = $3 \
          where workspace_id = $1 and id = any($2) and deleted_at is null and not needs_you",
    )
    .bind(workspace.as_uuid())
    .bind(&ids)
    .bind(now)
    .execute(conn)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_skip_reason_has_a_distinct_wire_form() {
        let all = [
            SkipReason::NotEnrolled,
            SkipReason::AlreadyInTrack,
            SkipReason::Terminal,
            SkipReason::NoTrackInLeadVersion,
            SkipReason::LiveInAnotherCampaign,
        ];
        let mut seen: Vec<&str> = all.iter().map(|reason| reason.as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), all.len(), "two reasons share a code");
        for reason in all {
            assert!(
                !reason.explanation().is_empty(),
                "{} has no explanation, and a reason an operator cannot act on is not a reason",
                reason.as_str()
            );
        }
    }

    #[test]
    fn the_terminal_states_are_exactly_the_ones_a_move_must_refuse() {
        // `campaign_lead`'s check constraint in 0113 lists nine states. Five
        // are movable; the other four mean the campaign has already stopped
        // sending to this person, and a sub-sequence must not restart it.
        for state in ["stopped", "bounced", "unsubscribed", "failed"] {
            assert!(
                !MOVABLE_STATES.contains(&state),
                "{state} would silently resume sending"
            );
        }
        for state in ["pending", "in_sequence", "paused", "completed", "replied"] {
            assert!(MOVABLE_STATES.contains(&state), "{state} should be movable");
        }
    }

    #[test]
    fn the_removal_reason_is_a_seeded_drop_reason_code() {
        // `campaign_lead.stop_reason_code` is `references drop_reason(code)`.
        // 0090 seeds `CANCELLED`; an invented code would be a foreign-key
        // failure at runtime rather than a compile error here.
        assert_eq!(REMOVAL_REASON, "CANCELLED");
        assert!(REMOVAL_REASON.chars().all(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn the_cancellation_reason_is_in_the_scheduled_send_vocabulary() {
        // 0111's `skip_reason` check constraint. `step_removed` is a member;
        // anything else is a check violation surfacing as a 500.
        assert_eq!(CANCELLED_SEND_REASON, "step_removed");
    }
}
