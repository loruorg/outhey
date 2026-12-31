//! Sub-sequences: branching a lead onto a different track, and the rules that
//! decide when that should happen.
//!
//! The sub-sequence *record* and its triggers are authored through
//! [`crate::services::sequence::SequenceService`], which owns the campaign's
//! step graph. This service owns the two things that graph does not: moving a
//! person between tracks, and evaluating the triggers that decide who moves.
//!
//! # One track per lead, and why that is structural
//!
//! [`tp_db::repo::subsequence`] carries the full argument. In one line: the
//! track is a single column on the enrolment row, the move is a compare-and-swap
//! on it, and the queued sends of the track being left are cancelled in the same
//! transaction. A lead cannot be in two tracks, and — the failure that actually
//! costs a prospect two emails — the track it left cannot still deliver.
//!
//! # An unsure classifier does not branch anybody
//!
//! A `lead_label` trigger fires on the outcome of the reply classifier, and
//! that classifier is allowed to say "I do not know". `0121_classification.sql`
//! spells the two ways it does so:
//!
//! - `outcome = 'abstained'`, with an `abstain_reason` from a closed list; and
//! - a `stage = 'model'` result whose verbatim evidence span was **not** found
//!   in the message (`evidence_verified = false`) — the repo's own
//!   hallucination check.
//!
//! Entering a sub-sequence is not reversible in any useful sense: the schema
//! forbids a sub-sequence track from rejoining the main one, and the lead's
//! previous position is not recorded anywhere. So branching on a guess is a
//! decision nobody can undo. [`decide`] therefore never enters a lead on an
//! unsure label; it routes the thread to `Needs you` — the rail the inbox
//! already has, not a second review surface nobody opens — and leaves the
//! enrolment exactly where it was. A **human** label (`label_set_by = 'human'`)
//! is never unsure, whatever the model thought of it, and a deterministic
//! trigger (`activity`, `reply_phrase`) is unaffected: those read facts, not
//! judgements.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::sequence as sequence_repo;
use tp_db::repo::subsequence as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{
    CampaignId, LeadId, SequenceStepId, SubsequenceId, ThreadId, TrackId, UserId, WorkspaceId,
};

use crate::AppCtx;

/// The most leads one move may name.
///
/// design-api.md §4.10.12 returns `202` with a job for this route; this
/// instance does the work inline, so the ceiling is what keeps one request
/// from holding a transaction open across a hundred thousand rows.
pub const MAX_LEADS_PER_MOVE: usize = 1_000;

/// The most enrolments one trigger sweep reads.
pub const MAX_SWEEP: i64 = 5_000;

/// What went wrong.
///
/// Deliberately **not** `#[non_exhaustive]`: the HTTP edge matches it
/// exhaustively, so adding a variant is a compile error at the one place that
/// has to decide a status code for it. A wildcard arm there would turn every
/// future failure into an unexplained `500`.
#[derive(Debug, thiserror::Error)]
pub enum SubsequenceError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such campaign or sub-sequence in this workspace.
    #[error("not found")]
    NotFound,
    /// The campaign has never sent, so no behaviour exists to react to.
    #[error("this campaign has not been launched")]
    CampaignNotLaunched,
    /// More than [`MAX_LEADS_PER_MOVE`] leads in one call.
    #[error("at most {MAX_LEADS_PER_MOVE} leads may be moved in one request")]
    TooManyLeads,
    /// A move named no leads at all.
    #[error("name at least one lead")]
    NoLeads,
    /// The sub-sequence has no track in the campaign's open draft, so there is
    /// nothing to copy.
    #[error("this sub-sequence has no steps in the current draft")]
    NothingToCopy,
    /// A `branch` step points at a track outside the copy, and duplicating it
    /// would silently retarget it.
    #[error("this sub-sequence contains a branch step and cannot be duplicated automatically")]
    BranchNotCopyable,
    /// A field failed validation.
    #[error("{message}")]
    Invalid {
        /// JSON pointer, without the leading slash.
        field: String,
        /// One sentence.
        message: String,
    },
}

/// This module's result type.
pub type Result<T> = std::result::Result<T, SubsequenceError>;

// ─────────────────────────────────────────────────────────────────────────────
// The trigger rules — a pure function, so it can be tested without a database
// ─────────────────────────────────────────────────────────────────────────────

/// The facts one lead presents to the trigger rules.
///
/// Built from [`repo::LeadFactsRow`], which reads all of it in one statement.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// Enrolment state.
    pub state: String,
    /// The track it is walking now.
    pub current_track_id: Option<TrackId>,
    /// Has ever opened.
    pub opened: bool,
    /// Has ever clicked.
    pub clicked: bool,
    /// Has ever replied.
    pub replied: bool,
    /// Its newest thread in this campaign.
    pub thread_id: Option<ThreadId>,
    /// The label on that thread, as a plain uuid so the matcher stays free of
    /// id-type plumbing.
    pub label_id: Option<uuid::Uuid>,
    /// Who set that label: `ai` | `rule` | `human` | `deterministic`.
    pub label_set_by: Option<String>,
    /// The live classification's outcome.
    pub classification_outcome: Option<String>,
    /// Its stage.
    pub classification_stage: Option<String>,
    /// Whether the model's evidence span was verified against the message.
    pub evidence_verified: Option<bool>,
    /// Why it abstained, when it did.
    pub abstain_reason: Option<String>,
    /// The newest inbound message body, for phrase rules.
    pub reply_text: Option<String>,
}

impl From<&repo::LeadFactsRow> for Facts {
    fn from(row: &repo::LeadFactsRow) -> Self {
        Self {
            lead_id: Some(row.lead_id),
            state: row.state.clone(),
            current_track_id: row.current_track_id,
            opened: row.opened,
            clicked: row.clicked,
            replied: row.replied,
            thread_id: row.thread_id,
            label_id: row.label_id.map(|id| id.as_uuid()),
            label_set_by: row.label_set_by.clone(),
            classification_outcome: row.classification_outcome.clone(),
            classification_stage: row.classification_stage.clone(),
            evidence_verified: row.evidence_verified,
            abstain_reason: row.abstain_reason.clone(),
            reply_text: row.reply_text.clone(),
        }
    }
}

/// Why a lead went to review rather than into a sub-sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewReason {
    /// The classifier declined to label the reply.
    ClassifierAbstained,
    /// The model produced a label but its verbatim evidence span was not found
    /// in the message, so the label is a hallucination candidate.
    EvidenceUnverified,
}

impl ReviewReason {
    /// The wire form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClassifierAbstained => "classifier_abstained",
            Self::EvidenceUnverified => "evidence_unverified",
        }
    }

    /// One sentence, written for the operator who finds the thread on the rail.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::ClassifierAbstained => {
                "the reply classifier did not reach a label for this reply, and a sub-sequence \
                 on this campaign branches on the label. Entering a sub-sequence cannot be \
                 undone, so the lead was left where it is and the thread was put on Needs you."
            }
            Self::EvidenceUnverified => {
                "the model returned a label whose quoted evidence was not found in the message, \
                 so the label is not trusted. The lead was left where it is and the thread was \
                 put on Needs you."
            }
        }
    }
}

/// What the rules decided for one lead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routing {
    /// Move it onto this sub-sequence's track.
    Enter {
        /// The sub-sequence.
        subsequence: SubsequenceId,
        /// Which authored rule fired.
        trigger_position: i16,
    },
    /// Do not move it. Put its thread on `Needs you` instead.
    Review {
        /// The thread to flag.
        thread: ThreadId,
        /// Why.
        reason: ReviewReason,
    },
    /// Nothing fired.
    NoMatch,
}

/// Is the live classification too unsure to branch a lead on?
///
/// A human label is never unsure: an operator who set it has already made the
/// judgement the model could not.
#[must_use]
pub fn classifier_doubt(facts: &Facts) -> Option<ReviewReason> {
    if facts.label_set_by.as_deref() == Some("human") {
        return None;
    }
    match facts.classification_outcome.as_deref() {
        Some("abstained") => Some(ReviewReason::ClassifierAbstained),
        Some(_) => {
            // `classification_band_shape` guarantees a model result carries a
            // confidence and a band; the evidence span is the separate check,
            // and an unverified one is exactly what 0121's comment says must
            // fall to Needs review.
            (facts.classification_stage.as_deref() == Some("model")
                && facts.evidence_verified != Some(true))
            .then_some(ReviewReason::EvidenceUnverified)
        }
        None => None,
    }
}

/// Decide what happens to one lead, given a campaign's enabled triggers.
///
/// Triggers are evaluated in authored order and combine with **OR**
/// (design-api.md §4.10.12): the first that fires wins. A `lead_label` rule is
/// skipped — not failed, skipped — when [`classifier_doubt`] says the label
/// cannot be trusted, so a deterministic rule later in the list still gets its
/// chance. If nothing fired and a label rule was skipped, the answer is
/// [`Routing::Review`].
#[must_use]
pub fn decide(facts: &Facts, triggers: &[sequence_repo::SubsequenceTriggerRow]) -> Routing {
    let mut doubt: Option<ReviewReason> = None;

    for trigger in triggers {
        let fired = match trigger.kind.as_str() {
            "lead_label" => {
                if let Some(reason) = classifier_doubt(facts) {
                    doubt = doubt.or(Some(reason));
                    false
                } else {
                    match (trigger.lead_label_id, facts.label_id) {
                        (Some(wanted), Some(actual)) => wanted.as_uuid() == actual,
                        _ => false,
                    }
                }
            }
            "activity" => match trigger.activity_event.as_deref() {
                Some("link_clicked") => facts.clicked,
                Some("email_opened") => facts.opened,
                // "Finished the sequence and never wrote back" — the only
                // time-shaped signal this table's vocabulary contains.
                Some("completed_without_reply") => facts.state == "completed" && !facts.replied,
                _ => false,
            },
            "reply_phrase" => trigger.phrases.as_ref().is_some_and(|phrases| {
                phrase_matches(
                    facts.reply_text.as_deref(),
                    phrases,
                    &trigger.match_mode,
                    trigger.case_sensitive,
                )
            }),
            _ => false,
        };

        if fired {
            return Routing::Enter {
                subsequence: trigger.subsequence_id,
                trigger_position: trigger.position,
            };
        }
    }

    match (doubt, facts.thread_id) {
        (Some(reason), Some(thread)) => Routing::Review { thread, reason },
        _ => Routing::NoMatch,
    }
}

/// Does a reply match one of a rule's phrases?
///
/// `exact` — the default — compares the **whole** normalised reply to the
/// phrase. `contains` looks for the phrase anywhere in it. That difference is
/// the entire point of the flag: with `contains`, a rule written for
/// "interested" fires on a reply that says "not interested", which is the trap
/// named in `0105_subsequence.sql` and in research §G. `exact` cannot do that.
///
/// Normalisation is whitespace collapse, then a trim of the punctuation a
/// sentence carries at its **edges**, then — unless the rule is case-sensitive
/// — ASCII-and-Unicode lowercasing. So "Not Interested\n", "not  interested"
/// and "Not interested." are the same reply.
///
/// The edge trim exists because `exact` is the default and a reply arrives from
/// a mail client as "Interested!", not as the bare token an operator types into
/// the rule. Without it the default mode is one a real reply can rarely satisfy,
/// and a rule that silently never fires is worse than no rule. It does not
/// reopen the negation trap: "not interested!" normalises to "not interested",
/// which still fails `exact` against "interested" and still passes `contains`
/// — the distinction the flag exists for is untouched.
#[must_use]
pub fn phrase_matches(
    text: Option<&str>,
    phrases: &[String],
    match_mode: &str,
    case_sensitive: bool,
) -> bool {
    let Some(raw) = text else { return false };
    let haystack = normalise(raw, case_sensitive);
    if haystack.is_empty() {
        return false;
    }
    phrases.iter().any(|phrase| {
        let needle = normalise(phrase, case_sensitive);
        if needle.is_empty() {
            return false;
        }
        if match_mode == "contains" {
            haystack.contains(&needle)
        } else {
            haystack == needle
        }
    })
}

/// Punctuation that carries no meaning at the start or end of a reply: the
/// sentence terminators and the quote/bracket family.
///
/// Deliberately **not** `char::is_ascii_punctuation`. That set also contains
/// `$`, `%`, `#`, `+`, `-` and `/`, which are load-bearing in phrases an
/// operator really writes — "$5k", "50%", "+1", "q3/q4" — and trimming them
/// would change what the rule means rather than tidy it.
const EDGE_PUNCTUATION: &[char] = &[
    '.', ',', '!', '?', ';', ':', '…', '"', '\'', '“', '”', '‘', '’', '«', '»', '(', ')', '[', ']',
    '{', '}',
];

fn normalise(text: &str, case_sensitive: bool) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    // Only the two ends. Interior punctuation is part of the phrase: trimming
    // it everywhere would make "interested, but not now" match "interested but
    // not now", which is a different sentence.
    let trimmed = collapsed.trim_matches(|c| EDGE_PUNCTUATION.contains(&c));
    if case_sensitive {
        trimmed.to_owned()
    } else {
        trimmed.to_lowercase()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The service
// ─────────────────────────────────────────────────────────────────────────────

/// What a move did.
#[derive(Debug, Clone, Default)]
pub struct MoveOutcome {
    /// Leads whose track changed.
    pub moved: Vec<LeadId>,
    /// Leads that did not move, and why.
    pub skipped: Vec<repo::Skip>,
    /// Queued sends cancelled so the vacated track cannot still deliver.
    pub sends_cancelled: u64,
}

impl From<repo::Move> for MoveOutcome {
    fn from(value: repo::Move) -> Self {
        Self {
            moved: value.moved,
            skipped: value.skipped,
            sends_cancelled: value.sends_cancelled,
        }
    }
}

/// What a trigger sweep did.
#[derive(Debug, Clone, Default)]
pub struct SweepOutcome {
    /// Enrolments examined.
    pub examined: usize,
    /// Leads moved, by sub-sequence.
    pub moved: Vec<LeadId>,
    /// Threads put on `Needs you` because the classifier was unsure.
    pub sent_to_review: Vec<ReviewedThread>,
    /// Leads no rule matched.
    pub unmatched: usize,
    /// Queued sends cancelled by the moves.
    pub sends_cancelled: u64,
}

/// One thread routed to review instead of being branched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedThread {
    /// The thread now on `Needs you`.
    pub thread_id: ThreadId,
    /// The lead it belongs to.
    pub lead_id: LeadId,
    /// Why it went there.
    pub reason: ReviewReason,
}

/// Moving leads between tracks, and the rules that decide who moves.
#[derive(Debug, Clone)]
pub struct SubsequenceService {
    ctx: AppCtx,
}

impl SubsequenceService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// Move named leads onto a sub-sequence's track.
    ///
    /// The manual half of "move a lead into a different track" — the fourth
    /// trigger kind in everything but name, and the one an operator reaches for
    /// when the rules did not catch a reply they can read perfectly well.
    pub async fn move_leads(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        subsequence: SubsequenceId,
        leads: &[LeadId],
    ) -> Result<MoveOutcome> {
        if leads.is_empty() {
            return Err(SubsequenceError::NoLeads);
        }
        if leads.len() > MAX_LEADS_PER_MOVE {
            return Err(SubsequenceError::TooManyLeads);
        }
        let leads = dedupe(leads);
        let now = self.now();
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let leads = leads.clone();
            Box::pin(async move {
                require_subsequence(conn, workspace, campaign, subsequence).await?;
                repo::enter(conn, workspace, campaign, subsequence, &leads, now).await
            })
        })
        .await
        .map_err(from_sentinel)?;
        Ok(outcome.into())
    }

    /// Take named leads out of a sub-sequence.
    ///
    /// This stops them; it does not put them back on the main track. See
    /// [`tp_db::repo::subsequence::leave`] for why the schema leaves no honest
    /// alternative.
    pub async fn remove_leads(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        subsequence: SubsequenceId,
        leads: &[LeadId],
    ) -> Result<MoveOutcome> {
        if leads.is_empty() {
            return Err(SubsequenceError::NoLeads);
        }
        if leads.len() > MAX_LEADS_PER_MOVE {
            return Err(SubsequenceError::TooManyLeads);
        }
        let leads = dedupe(leads);
        let now = self.now();
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let leads = leads.clone();
            Box::pin(async move {
                require_subsequence(conn, workspace, campaign, subsequence).await?;
                repo::leave(conn, workspace, campaign, subsequence, &leads, now).await
            })
        })
        .await
        .map_err(from_sentinel)?;
        Ok(outcome.into())
    }

    /// A page of the leads currently walking one sub-sequence.
    pub async fn members(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        subsequence: SubsequenceId,
        after: Option<(DateTime<Utc>, LeadId)>,
        limit: i64,
    ) -> Result<Vec<repo::MemberRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        require_subsequence(&mut conn, workspace, campaign, subsequence)
            .await
            .map_err(from_sentinel)?;
        Ok(repo::members(&mut conn, workspace, campaign, subsequence, after, limit).await?)
    }

    /// How many leads are on one sub-sequence's track.
    pub async fn member_count(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        subsequence: SubsequenceId,
    ) -> Result<i64> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::member_count(&mut conn, workspace, campaign, subsequence).await?)
    }

    /// Run every enabled trigger of a campaign over its enrolments.
    ///
    /// `leads` empty means the whole campaign, bounded by [`MAX_SWEEP`].
    ///
    /// Each lead is decided by [`decide`] and then moved with the same
    /// compare-and-swap a manual move uses, so a sweep that races an operator
    /// cannot double-enrol anybody. A lead the classifier is unsure about is
    /// **not** moved: its thread goes on `Needs you` and the sweep reports it.
    pub async fn apply_triggers(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        leads: &[LeadId],
        only: Option<SubsequenceId>,
    ) -> Result<SweepOutcome> {
        if leads.len() > MAX_LEADS_PER_MOVE {
            return Err(SubsequenceError::TooManyLeads);
        }
        let leads = dedupe(leads);
        let now = self.now();

        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let leads = leads.clone();
            Box::pin(async move {
                let campaign_row = campaign_repo::find(conn, workspace, campaign)
                    .await?
                    .ok_or(DbError::NotFound { entity: "campaign" })?;
                if campaign_row.first_launched_at.is_none() {
                    return Err(DbError::Check {
                        constraint: "subsequence_campaign_not_launched".to_owned(),
                    });
                }

                let mut triggers =
                    sequence_repo::list_subsequence_triggers(conn, workspace, campaign).await?;
                if let Some(wanted) = only {
                    triggers.retain(|trigger| trigger.subsequence_id == wanted);
                }
                // Authored order across the whole campaign: `position` is
                // unique per sub-sequence, so the sub-sequence id breaks the
                // tie and the evaluation order is deterministic.
                triggers
                    .sort_by_key(|trigger| (trigger.position, trigger.subsequence_id.as_uuid()));

                let facts = repo::lead_facts(conn, workspace, campaign, &leads, MAX_SWEEP).await?;

                let mut sweep = SweepOutcome {
                    examined: facts.len(),
                    ..SweepOutcome::default()
                };
                let mut by_subsequence: Vec<(SubsequenceId, Vec<LeadId>)> = Vec::new();
                let mut to_review: Vec<ThreadId> = Vec::new();

                for row in &facts {
                    match decide(&Facts::from(row), &triggers) {
                        Routing::Enter { subsequence, .. } => {
                            match by_subsequence.iter_mut().find(|(id, _)| *id == subsequence) {
                                Some((_, bucket)) => bucket.push(row.lead_id),
                                None => by_subsequence.push((subsequence, vec![row.lead_id])),
                            }
                        }
                        Routing::Review { thread, reason } => {
                            to_review.push(thread);
                            sweep.sent_to_review.push(ReviewedThread {
                                thread_id: thread,
                                lead_id: row.lead_id,
                                reason,
                            });
                        }
                        Routing::NoMatch => sweep.unmatched = sweep.unmatched.saturating_add(1),
                    }
                }

                for (subsequence, bucket) in &by_subsequence {
                    let moved =
                        repo::enter(conn, workspace, campaign, *subsequence, bucket, now).await?;
                    sweep.sends_cancelled =
                        sweep.sends_cancelled.saturating_add(moved.sends_cancelled);
                    sweep.moved.extend(moved.moved);
                }

                repo::flag_for_review(conn, workspace, &to_review, now).await?;
                Ok(sweep)
            })
        })
        .await
        .map_err(from_sentinel)?;
        Ok(outcome)
    }

    /// Copy a sub-sequence, its triggers and its steps into the campaign's open
    /// draft.
    ///
    /// The copy lands in the **draft**, never in a published version: a lead
    /// halfway through version 3 keeps walking version 3, and adding a track to
    /// a published snapshot would rewrite what somebody is already inside.
    ///
    /// It refuses a sub-sequence containing a `branch` step. A branch points at
    /// a `sequence_track` by id, and copying it would either retarget the copy
    /// at the original's branch track — silently entangling two sub-sequences —
    /// or drop the target and change what the step does. Refusing out loud is
    /// the only honest option this schema leaves.
    pub async fn duplicate(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        subsequence: SubsequenceId,
        draft: tp_db::repo::sequence::SequenceVersionRow,
        actor: Option<UserId>,
    ) -> Result<SubsequenceId> {
        let now = self.now();
        let draft_id = draft.id;
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let source = require_subsequence(conn, workspace, campaign, subsequence).await?;

                let tracks = sequence_repo::list_tracks(conn, workspace, draft_id).await?;
                let source_track = tracks
                    .iter()
                    .find(|track| track.subsequence_id == Some(subsequence))
                    .ok_or(DbError::Check {
                        constraint: "subsequence_nothing_to_copy".to_owned(),
                    })?;
                let steps =
                    sequence_repo::list_track_steps(conn, workspace, source_track.id).await?;
                if steps.iter().any(|step| step.kind == "branch") {
                    return Err(DbError::Check {
                        constraint: "subsequence_branch_not_copyable".to_owned(),
                    });
                }

                let taken: BTreeSet<String> =
                    sequence_repo::list_subsequences(conn, workspace, campaign)
                        .await?
                        .into_iter()
                        .map(|row| row.name.trim().to_lowercase())
                        .collect();
                let name = next_copy_name(&source.name, &taken);

                let new_id = SubsequenceId::new();
                copy_record(conn, workspace, subsequence, new_id, &name, actor).await?;

                let position = i16::try_from(tracks.len().saturating_add(1)).unwrap_or(i16::MAX);
                let new_track = TrackId::new();
                sequence_repo::insert_track(
                    conn,
                    workspace,
                    &sequence_repo::SequenceTrackRow {
                        id: new_track,
                        sequence_version_id: draft_id,
                        kind: "subsequence".to_owned(),
                        name: name.clone(),
                        parent_track_id: None,
                        depth: 0,
                        position,
                        on_complete: "terminate".to_owned(),
                        subsequence_id: Some(new_id),
                    },
                )
                .await?;

                copy_steps(conn, workspace, draft_id, new_track, &steps, actor).await?;

                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok(new_id)
            })
        })
        .await
        .map_err(from_sentinel)
    }
}

/// Copy the sub-sequence row and its triggers under a new id.
///
/// The record is copied column-by-column in SQL rather than field-by-field in
/// Rust, so a column added to `subsequence` later is carried by the copy
/// without anybody remembering to add it here — except `status`, which is
/// forced to `draft`. A duplicate that started `active` would begin moving
/// leads the moment it was made, and the operator who clicked "duplicate" asked
/// for a starting point, not a second live rule set.
///
/// Triggers copy verbatim, `enabled` included: a copy that silently disabled
/// its rules would look like it worked and catch nobody. The `draft` status is
/// what stops it acting before an operator says so.
async fn copy_record(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    source: SubsequenceId,
    target: SubsequenceId,
    name: &str,
    actor: Option<UserId>,
) -> std::result::Result<(), DbError> {
    sqlx::query(
        "insert into subsequence \
             (id, workspace_id, campaign_id, name, status, daily_limit_mode, \
              daily_limit, ignore_mailbox_daily_limits, auto_resume_on_new_match, \
              re_entry_policy, re_entry_cooldown_days, created_by_user_id) \
         select $1, $2, campaign_id, $4, 'draft', daily_limit_mode, daily_limit, \
                ignore_mailbox_daily_limits, auto_resume_on_new_match, \
                re_entry_policy, re_entry_cooldown_days, $5 \
           from subsequence where workspace_id = $2 and id = $3",
    )
    .bind(target.as_uuid())
    .bind(workspace.as_uuid())
    .bind(source.as_uuid())
    .bind(name)
    .bind(actor.map(|id| id.as_uuid()))
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into subsequence_trigger \
             (id, workspace_id, subsequence_id, position, kind, lead_label_id, \
              activity_event, phrases, match_mode, case_sensitive, enabled) \
         select gen_random_uuid(), workspace_id, $3, position, kind, lead_label_id, \
                activity_event, phrases, match_mode, case_sensitive, enabled \
           from subsequence_trigger \
          where workspace_id = $1 and subsequence_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(source.as_uuid())
    .bind(target.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Copy a track's steps, and each step's variants, onto a new track.
///
/// Two passes, because `thread_under_step_id` points at another step of the
/// same track: every new id has to exist before any of them can be remapped,
/// and a copy that kept the originals' ids would thread the new steps under the
/// *old* sub-sequence's emails — which is the kind of bug that is invisible
/// until a prospect gets a follow-up quoting a message they never received.
///
/// `branch_true_track_id` is cleared rather than remapped; the caller has
/// already refused a track containing a `branch` step, so this is belt and
/// braces on a column that must never point outside the copy.
async fn copy_steps(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    version: tp_domain::ids::SequenceVersionId,
    track: TrackId,
    steps: &[sequence_repo::SequenceStepRow],
    actor: Option<UserId>,
) -> std::result::Result<(), DbError> {
    let remap: Vec<(SequenceStepId, SequenceStepId)> = steps
        .iter()
        .map(|step| (step.id, SequenceStepId::new()))
        .collect();
    let lookup = |old: SequenceStepId| {
        remap
            .iter()
            .find(|(source, _)| *source == old)
            .map(|(_, new)| *new)
    };

    for step in steps {
        let Some(new_step_id) = lookup(step.id) else {
            continue;
        };
        let mut copy = step.clone();
        copy.id = new_step_id;
        copy.sequence_version_id = version;
        copy.track_id = track;
        copy.thread_under_step_id = step.thread_under_step_id.and_then(lookup);
        copy.branch_true_track_id = None;
        sequence_repo::insert_step(conn, workspace, &copy).await?;

        for variant in sequence_repo::list_variants(conn, workspace, step.id).await? {
            let mut variant_copy = variant.clone();
            variant_copy.id = tp_domain::ids::SequenceVariantId::new();
            variant_copy.sequence_step_id = new_step_id;
            sequence_repo::insert_variant(conn, workspace, &variant_copy, actor).await?;
        }
    }
    Ok(())
}

/// `"Warm leads"` → `"Warm leads (copy)"`, then `(copy 2)`, `(copy 3)`, …
///
/// `subsequence_unique_name` is unique on `(campaign_id, name_normalised)`
/// where the normalisation is `lower(btrim(name))`, so the candidate is
/// compared the same way the index would compare it. The name column caps at
/// 120 characters, so the stem is trimmed to leave room for the suffix.
fn next_copy_name(source: &str, taken: &BTreeSet<String>) -> String {
    const MAX: usize = 120;
    for attempt in 1..=99_u32 {
        let suffix = if attempt == 1 {
            " (copy)".to_owned()
        } else {
            format!(" (copy {attempt})")
        };
        let room = MAX.saturating_sub(suffix.chars().count());
        let stem: String = source.trim().chars().take(room).collect();
        let candidate = format!("{}{suffix}", stem.trim_end());
        if !taken.contains(&candidate.trim().to_lowercase()) {
            return candidate;
        }
    }
    // Ninety-nine copies of one sub-sequence is not a case worth a fallible
    // signature; the unique index refuses a hundredth and the caller sees a
    // conflict rather than a wrong name.
    let stem: String = source.trim().chars().take(MAX.saturating_sub(12)).collect();
    format!("{} (copy 100)", stem.trim_end())
}

/// Drop duplicate ids while keeping the caller's order.
///
/// A body naming the same lead twice must not produce two moves — the
/// compare-and-swap would report the second as `already_in_track`, which is
/// true but reads like a bug in the response.
fn dedupe(leads: &[LeadId]) -> Vec<LeadId> {
    let mut seen: BTreeSet<uuid::Uuid> = BTreeSet::new();
    leads
        .iter()
        .filter(|lead| seen.insert(lead.as_uuid()))
        .copied()
        .collect()
}

/// The sub-sequence, or `NotFound` — including "exists, but in another
/// campaign", which is a `404` for the same reason a cross-workspace id is.
async fn require_subsequence(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    subsequence: SubsequenceId,
) -> std::result::Result<sequence_repo::SubsequenceRow, DbError> {
    sequence_repo::list_subsequences(conn, workspace, campaign)
        .await?
        .into_iter()
        .find(|row| row.id == subsequence)
        .ok_or(DbError::NotFound {
            entity: "subsequence",
        })
}

/// Map the sentinel constraint names this module raises inside a transaction
/// back to typed errors.
///
/// The sentinels exist because `scoped_transaction` carries a `DbError`, not
/// this module's error type; naming them here keeps the closure honest and the
/// mapping in one place.
fn from_sentinel(error: DbError) -> SubsequenceError {
    match error {
        DbError::NotFound { .. } => SubsequenceError::NotFound,
        DbError::Check { ref constraint } => match constraint.as_str() {
            "subsequence_campaign_not_launched" => SubsequenceError::CampaignNotLaunched,
            "subsequence_nothing_to_copy" => SubsequenceError::NothingToCopy,
            "subsequence_branch_not_copyable" => SubsequenceError::BranchNotCopyable,
            _ => SubsequenceError::Db(error),
        },
        other => SubsequenceError::Db(other),
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;
    use tp_domain::ids::LeadLabelId;

    fn trigger(kind: &str, position: i16) -> sequence_repo::SubsequenceTriggerRow {
        sequence_repo::SubsequenceTriggerRow {
            subsequence_id: SubsequenceId::new(),
            position,
            kind: kind.to_owned(),
            lead_label_id: None,
            activity_event: None,
            phrases: None,
            match_mode: "exact".to_owned(),
            case_sensitive: false,
        }
    }

    fn replied_facts() -> Facts {
        Facts {
            lead_id: Some(LeadId::new()),
            state: "in_sequence".to_owned(),
            replied: true,
            thread_id: Some(ThreadId::new()),
            ..Facts::default()
        }
    }

    #[test]
    fn an_abstaining_classifier_routes_to_review_and_branches_nobody() {
        let label = LeadLabelId::new();
        let mut rule = trigger("lead_label", 1);
        rule.lead_label_id = Some(label);

        let mut facts = replied_facts();
        // The thread still carries a label from an earlier, superseded run.
        facts.label_id = Some(label.as_uuid());
        facts.classification_outcome = Some("abstained".to_owned());
        facts.abstain_reason = Some("below_threshold".to_owned());

        match decide(&facts, std::slice::from_ref(&rule)) {
            Routing::Review { reason, .. } => {
                assert_eq!(reason, ReviewReason::ClassifierAbstained);
            }
            other => panic!("an unsure classifier must not branch a lead: {other:?}"),
        }
    }

    #[test]
    fn a_model_label_with_unverified_evidence_is_treated_as_unsure() {
        let label = LeadLabelId::new();
        let mut rule = trigger("lead_label", 1);
        rule.lead_label_id = Some(label);

        let mut facts = replied_facts();
        facts.label_id = Some(label.as_uuid());
        facts.classification_outcome = Some("labelled".to_owned());
        facts.classification_stage = Some("model".to_owned());
        facts.evidence_verified = Some(false);

        assert!(matches!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::Review {
                reason: ReviewReason::EvidenceUnverified,
                ..
            }
        ));
    }

    #[test]
    fn a_human_label_is_never_unsure() {
        let label = LeadLabelId::new();
        let mut rule = trigger("lead_label", 1);
        rule.lead_label_id = Some(label);

        let mut facts = replied_facts();
        facts.label_id = Some(label.as_uuid());
        facts.label_set_by = Some("human".to_owned());
        // The model abstained; the operator did not.
        facts.classification_outcome = Some("abstained".to_owned());

        assert!(matches!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::Enter { .. }
        ));
    }

    #[test]
    fn a_verified_model_label_branches_normally() {
        let label = LeadLabelId::new();
        let mut rule = trigger("lead_label", 1);
        rule.lead_label_id = Some(label);

        let mut facts = replied_facts();
        facts.label_id = Some(label.as_uuid());
        facts.classification_outcome = Some("labelled".to_owned());
        facts.classification_stage = Some("model".to_owned());
        facts.evidence_verified = Some(true);

        assert!(matches!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::Enter {
                trigger_position: 1,
                ..
            }
        ));
    }

    #[test]
    fn a_deterministic_rule_still_fires_while_the_classifier_is_unsure() {
        // Doubt about a label must not disable a click. `activity` reads a
        // fact; only `lead_label` reads a judgement.
        let mut label_rule = trigger("lead_label", 1);
        label_rule.lead_label_id = Some(LeadLabelId::new());
        let mut click_rule = trigger("activity", 2);
        click_rule.activity_event = Some("link_clicked".to_owned());

        let mut facts = replied_facts();
        facts.clicked = true;
        facts.classification_outcome = Some("abstained".to_owned());

        assert!(matches!(
            decide(&facts, &[label_rule, click_rule]),
            Routing::Enter {
                trigger_position: 2,
                ..
            }
        ));
    }

    #[test]
    fn completed_without_reply_needs_both_halves() {
        let mut rule = trigger("activity", 1);
        rule.activity_event = Some("completed_without_reply".to_owned());

        let mut facts = Facts {
            state: "completed".to_owned(),
            ..Facts::default()
        };
        assert!(matches!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::Enter { .. }
        ));
        facts.replied = true;
        assert_eq!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::NoMatch
        );
        facts.replied = false;
        facts.state = "in_sequence".to_owned();
        assert_eq!(
            decide(&facts, std::slice::from_ref(&rule)),
            Routing::NoMatch
        );
    }

    #[test]
    fn exact_is_the_default_because_contains_matches_the_opposite_reply() {
        let phrases = vec!["interested".to_owned()];
        // The trap, stated as a test: `contains` fires on the negation.
        assert!(phrase_matches(
            Some("Not interested, thanks"),
            &phrases,
            "contains",
            false
        ));
        assert!(!phrase_matches(
            Some("Not interested, thanks"),
            &phrases,
            "exact",
            false
        ));
        assert!(phrase_matches(
            Some("  Interested \n"),
            &phrases,
            "exact",
            false
        ));
    }

    #[test]
    fn exact_matches_a_reply_as_a_mail_client_actually_sends_it() {
        // Whitespace was already collapsed; the punctuation is the part that
        // used to make `exact` — the default — unfireable on a real reply.
        let phrases = vec!["interested".to_owned()];
        for reply in [
            "\n  Interested!  ",
            "Interested.",
            "interested?",
            "\"Interested\"",
            "  interested  \r\n",
        ] {
            assert!(
                phrase_matches(Some(reply), &phrases, "exact", false),
                "{reply:?} is the same reply"
            );
        }
        // And the trap stays shut: the edge trim does not turn a negation into
        // a match.
        assert!(!phrase_matches(
            Some("Not interested!"),
            &phrases,
            "exact",
            false
        ));
        assert!(phrase_matches(
            Some("Not interested!"),
            &phrases,
            "contains",
            false
        ));
    }

    #[test]
    fn a_symbol_that_is_part_of_the_phrase_is_not_trimmed_away() {
        // `is_ascii_punctuation` would eat all three of these and quietly widen
        // the rule; `EDGE_PUNCTUATION` is a curated set for exactly this reason.
        for phrase in ["50%", "$5k", "+1"] {
            let phrases = vec![phrase.to_owned()];
            assert!(
                phrase_matches(Some(phrase), &phrases, "exact", false),
                "{phrase} must survive normalisation"
            );
            assert!(
                !phrase_matches(Some("50"), &phrases, "exact", false),
                "{phrase} must not collapse to its digits"
            );
        }
    }

    #[test]
    fn a_reply_that_is_only_punctuation_matches_nothing() {
        let phrases = vec!["interested".to_owned()];
        assert!(!phrase_matches(Some("..."), &phrases, "contains", false));
        assert!(!phrase_matches(
            Some("interested"),
            &[".".to_owned()],
            "contains",
            false
        ));
    }

    #[test]
    fn case_sensitivity_is_honoured_in_both_directions() {
        let phrases = vec!["Interested".to_owned()];
        assert!(!phrase_matches(Some("interested"), &phrases, "exact", true));
        assert!(phrase_matches(Some("Interested"), &phrases, "exact", true));
        assert!(phrase_matches(Some("interested"), &phrases, "exact", false));
    }

    #[test]
    fn a_reply_rule_without_a_reply_matches_nothing() {
        let phrases = vec!["interested".to_owned()];
        assert!(!phrase_matches(None, &phrases, "contains", false));
        assert!(!phrase_matches(Some("   "), &phrases, "contains", false));
        assert!(!phrase_matches(Some("interested"), &[], "contains", false));
    }

    #[test]
    fn triggers_are_evaluated_in_authored_order_and_the_first_wins() {
        let mut first = trigger("activity", 1);
        first.activity_event = Some("email_opened".to_owned());
        let mut second = trigger("activity", 2);
        second.activity_event = Some("link_clicked".to_owned());

        let facts = Facts {
            opened: true,
            clicked: true,
            ..Facts::default()
        };
        assert!(matches!(
            decide(&facts, &[first, second]),
            Routing::Enter {
                trigger_position: 1,
                ..
            }
        ));
    }

    #[test]
    fn a_copy_name_avoids_the_names_the_unique_index_would_refuse() {
        let mut taken = BTreeSet::new();
        taken.insert("warm leads".to_owned());
        assert_eq!(next_copy_name("Warm leads", &taken), "Warm leads (copy)");
        taken.insert("warm leads (copy)".to_owned());
        assert_eq!(next_copy_name("Warm leads", &taken), "Warm leads (copy 2)");
    }

    #[test]
    fn a_copy_name_stays_inside_the_column_bound() {
        let long = "n".repeat(200);
        let name = next_copy_name(&long, &BTreeSet::new());
        assert!(
            name.chars().count() <= 120,
            "`subsequence_name_len` caps the column at 120; {} would be refused",
            name.chars().count()
        );
    }

    #[test]
    fn a_repeated_lead_id_produces_one_move() {
        let lead = LeadId::new();
        let other = LeadId::new();
        assert_eq!(dedupe(&[lead, other, lead]), vec![lead, other]);
    }

    #[test]
    fn every_review_reason_says_something_an_operator_can_act_on() {
        for reason in [
            ReviewReason::ClassifierAbstained,
            ReviewReason::EvidenceUnverified,
        ] {
            assert!(!reason.as_str().is_empty());
            assert!(reason.explanation().len() > 40);
        }
        assert_ne!(
            ReviewReason::ClassifierAbstained.as_str(),
            ReviewReason::EvidenceUnverified.as_str()
        );
    }
}
