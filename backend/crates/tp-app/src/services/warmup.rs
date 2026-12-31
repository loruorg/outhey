//! Warmup: pools, pairing, the ramp curve, spam rescue, filter tags, analytics
//! and the readiness gates.
//!
//! # The three refusals this module is built around
//!
//! 1. **Volume is capped, never faked.** A pool with six mailboxes cannot
//!    produce twenty distinct daily pairings, and [`pairing::plan`] returns
//!    six with `capped_by = PoolSize` rather than inventing partners or
//!    pairing two mailboxes twice in a day.
//! 2. **A placement figure is measured against the operator's own pool, and
//!    says so.** [`analytics::Caveat`] is part of the contract rather than the
//!    documentation: clients render it next to the number.
//! 3. **A readiness gate that could not be measured does not pass.** The
//!    conditional gate rule — a measured failure blocks, an absent measurement
//!    warns — is [`readiness::Hardness::Conditional`], and the schema asserts
//!    the same rule as a check constraint so it cannot drift.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_db::repo::mailbox as mailbox_repo;
use tp_db::repo::warmup as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::error::DomainError;
use tp_domain::ids::{MailboxId, UserId, WarmupPoolId, WorkspaceId};

use crate::AppCtx;

// ── the ramp curve ──────────────────────────────────────────────────────────

/// Use the same ramp for the plan, the live delivery check and the editor.
#[must_use]
pub fn shape_for(settings: &repo::SettingRow) -> curve::Shape {
    curve::Shape {
        start: u32::try_from(settings.ramp_start).unwrap_or(0),
        growth: settings.ramp_growth,
        step: u32::try_from(settings.increase_by_day).unwrap_or(0),
        daily_limit: u32::try_from(settings.daily_limit).unwrap_or(0),
        plateau_from_day: u32::try_from(settings.plateau_from_day).unwrap_or(1),
        disable_slow_warmup: settings.disable_slow_warmup,
    }
}

/// A scheduled reply must respect the same daily cap as the first message.
#[must_use]
pub fn daily_cap(settings: &repo::SettingRow, prior_days: i64, today: NaiveDate) -> u32 {
    if !settings.enabled || (settings.weekdays_only && is_weekend(today)) {
        return 0;
    }
    let day = u32::try_from(prior_days.saturating_add(1)).unwrap_or(u32::MAX);
    let volume = curve::target(&shape_for(settings), day);
    if is_weekend(today) {
        curve::damp(
            volume,
            u16::try_from(settings.weekend_damping_pct).unwrap_or(0),
        )
    } else {
        volume
    }
}

/// The same set of partners drives both the scheduler and the ramp display.
/// Previously assigned partners still count toward today's ceiling.
async fn candidates_for_day(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    pool_id: WarmupPoolId,
    settings: &repo::SettingRow,
    today: NaiveDate,
) -> Result<(Vec<pairing::Candidate>, u32), DomainError> {
    let members = repo::pool_pairing_candidates(conn, workspace, pool_id)
        .await
        .map_err(map_db("pool"))?;
    let cooldown_since = today - Duration::days(i64::from(settings.pair_cooldown_days));
    let recent = repo::recent_partners(conn, mailbox, cooldown_since)
        .await
        .map_err(map_db("warmup"))?;
    let candidates: Vec<pairing::Candidate> = members
        .iter()
        .map(|member| pairing::Candidate {
            mailbox_id: member.mailbox_id,
            workspace_id: member.workspace_id,
            // Already resolved from the address by `0208` when the
            // membership row carries no domain of its own.
            sending_domain: member.sending_domain.clone(),
            esp: member.esp.clone(),
            receive_headroom: u32::try_from(member.receive_headroom).unwrap_or(0),
            last_paired_on: recent
                .iter()
                .find(|(partner, _)| *partner == member.mailbox_id)
                .map(|(_, on)| *on),
        })
        .collect();

    let reserved = recent.iter().filter(|(_, day)| *day == today).count();
    Ok((candidates, u32::try_from(reserved).unwrap_or(u32::MAX)))
}

/// Count partners after applying domain, cooldown and receive limits.
pub async fn capacity_for_day(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    settings: &repo::SettingRow,
    today: NaiveDate,
) -> Result<Option<u32>, DomainError> {
    let Some(pool) = settings.pool_id else {
        return Ok(None);
    };
    let mailbox = settings.mailbox_id;
    let sender = mailbox_repo::find(conn, workspace, mailbox)
        .await
        .map_err(map_db("mailbox"))?
        .ok_or_else(|| DomainError::whole_request("not_found", "No such mailbox."))?;
    let (candidates, reserved) =
        candidates_for_day(conn, workspace, mailbox, pool, settings, today).await?;
    let plan = pairing::plan(&pairing::Inputs {
        sender: mailbox,
        sender_domain: sender
            .email
            .split_once('@')
            .map_or("", |(_, domain)| domain),
        sender_esp: sender.esp.as_deref(),
        candidates: &candidates,
        wanted: u32::MAX,
        cooldown_days: i64::from(settings.pair_cooldown_days).max(1),
        today,
    });
    Ok(Some(reserved.saturating_add(
        u32::try_from(plan.pairings.len()).unwrap_or(u32::MAX),
    )))
}

async fn require_pool(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
) -> Result<(), DomainError> {
    if !repo::pools(conn, workspace)
        .await
        .map_err(map_db("pool"))?
        .iter()
        .any(|p| p.id == pool)
    {
        return Err(DomainError::whole_request(
            "not_found",
            "Select a pool available to this workspace.",
        ));
    }
    Ok(())
}

/// How much warmup mail a mailbox sends today.
pub mod curve {
    /// The settings that shape the curve.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Shape {
        /// Where the ramp starts.
        pub start: u32,
        /// Multiplicative growth per accrued day.
        pub growth: f64,
        /// Additive growth per accrued day.
        pub step: u32,
        /// The ceiling.
        pub daily_limit: u32,
        /// The day the curve flattens regardless of the ceiling.
        pub plateau_from_day: u32,
        /// Whether the operator skipped the ramp entirely.
        pub disable_slow_warmup: bool,
    }

    /// Why today's volume is lower than the curve alone would give.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum CappedBy {
        /// The pool is smaller than the ramp asks for. **Capped, not faked.**
        PoolSize,
        /// The ramp has not reached the ceiling yet.
        Ramp,
        /// Partners have already received as much as they may today.
        ReceiveCaps,
        /// A weekend.
        Weekend,
        /// A holiday in the configured calendar.
        Holiday,
        /// The operator's own setting.
        Operator,
    }

    impl CappedBy {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::PoolSize => "pool_size",
                Self::Ramp => "ramp",
                Self::ReceiveCaps => "receive_caps",
                Self::Weekend => "weekend",
                Self::Holiday => "holiday",
                Self::Operator => "operator",
            }
        }
    }

    /// Today's target volume, before pool availability is considered.
    ///
    /// `v = min(limit, v × growth + step)`, iterated from `start`. Generated
    /// from a curve rather than tabulated so an operator can change `growth`
    /// without a release, and clamped at every step so no combination of inputs
    /// produces an overflow or a volume above the ceiling.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the value is floored and checked finite and positive first, float-to-int `as` saturates rather than wrapping, and the try_from re-checks the range before it becomes a volume"
    )]
    pub fn target(shape: &Shape, ramp_day: u32) -> u32 {
        if shape.disable_slow_warmup {
            return shape.daily_limit;
        }
        let effective_day = ramp_day.min(shape.plateau_from_day.max(1));
        let mut volume = f64::from(shape.start);
        for _ in 1..effective_day {
            volume = volume.mul_add(shape.growth.clamp(1.0, 3.0), f64::from(shape.step));
            if volume >= f64::from(shape.daily_limit) {
                return shape.daily_limit;
            }
        }
        let rounded = volume.floor();
        if !rounded.is_finite() || rounded <= 0.0 {
            return 0;
        }
        u32::try_from(rounded as i64)
            .unwrap_or(shape.daily_limit)
            .min(shape.daily_limit)
    }

    /// Damp a volume for a weekend or a holiday.
    ///
    /// Zero weekend traffic is itself a machine signature, which is why
    /// damping is the default and `weekdays_only` is the opt-in.
    #[must_use]
    pub fn damp(volume: u32, damping_pct: u16) -> u32 {
        let kept = 100_u32.saturating_sub(u32::from(damping_pct.min(100)));
        volume
            .saturating_mul(kept)
            .checked_div(100)
            .unwrap_or(volume)
    }

    /// The steady-state maintenance volume once a mailbox is warm.
    ///
    /// Tracks a share of campaign volume between a floor and a ceiling: a
    /// mailbox that stops exchanging warmup mail entirely loses the signal that
    /// kept it healthy, and one that keeps ramping forever is wasting sends.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the value is floored and finite-checked first, and float-to-int `as` saturates rather than wrapping; the try_from below re-checks the range"
    )]
    pub fn steady_state(campaign_volume: u32, share: f64, floor: u32, ceiling: u32) -> u32 {
        let scaled = f64::from(campaign_volume) * share.clamp(0.0, 1.0);
        let tracked = if scaled.is_finite() && scaled > 0.0 {
            u32::try_from(scaled.floor() as i64).unwrap_or(floor)
        } else {
            0
        };
        tracked.clamp(floor.min(ceiling), ceiling)
    }
}

// ── pairing ─────────────────────────────────────────────────────────────────

/// Choosing who exchanges warmup mail with whom.
pub mod pairing {
    use chrono::NaiveDate;
    use tp_domain::ids::{MailboxId, WorkspaceId};

    /// One candidate partner.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Candidate {
        /// The mailbox.
        pub mailbox_id: MailboxId,
        /// Its workspace, which may differ inside an instance-scoped pool.
        pub workspace_id: WorkspaceId,
        /// Its sending domain. **Never pair two mailboxes on one domain**:
        /// self-domain traffic teaches a provider nothing about external
        /// reputation.
        pub sending_domain: String,
        /// Its ESP, for stratification.
        pub esp: Option<String>,
        /// How much more it may receive today.
        pub receive_headroom: u32,
        /// When it last paired with this sender.
        pub last_paired_on: Option<NaiveDate>,
    }

    /// One chosen pairing.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Chosen {
        /// The partner.
        pub recipient: MailboxId,
        /// Its workspace.
        pub recipient_workspace: WorkspaceId,
        /// Its domain, recorded so the cross-domain constraint is checkable
        /// after the fact.
        pub recipient_domain: String,
        /// Its ESP.
        pub recipient_esp: Option<String>,
    }

    /// The result of planning one sender's day.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Plan {
        /// The chosen partners.
        pub pairings: Vec<Chosen>,
        /// Why fewer were chosen than asked for, when fewer were.
        pub capped_by: Option<super::curve::CappedBy>,
    }

    /// What the planner needs.
    #[derive(Debug, Clone)]
    pub struct Inputs<'a> {
        /// The sending mailbox.
        pub sender: MailboxId,
        /// Its domain.
        pub sender_domain: &'a str,
        /// Its ESP.
        pub sender_esp: Option<&'a str>,
        /// Every active member of the pool except the sender.
        pub candidates: &'a [Candidate],
        /// How many messages the ramp asks for today.
        pub wanted: u32,
        /// Days before two mailboxes may pair again.
        pub cooldown_days: i64,
        /// Today.
        pub today: NaiveDate,
    }

    /// Choose today's partners.
    ///
    /// The rules, in the order they are applied:
    ///
    /// 1. **Never the same sending domain.** Enforced here and again by a check
    ///    constraint, because it is the rule that makes the traffic mean
    ///    anything.
    /// 2. **Cooldown.** Two mailboxes that paired within `cooldown_days` are
    ///    skipped, so the same pair does not carry a whole ramp.
    /// 3. **Receive caps.** A mailbox that receives far more than it sends is
    ///    not symmetric traffic, so a partner with no headroom is skipped.
    /// 4. **ESP stratification.** Partners are taken round-robin across ESPs,
    ///    so an all-Gmail pool does not produce an all-Gmail day when it has
    ///    anything else in it.
    /// 5. **Cap, do not fake.** If fewer partners are available than asked
    ///    for, fewer are returned and `capped_by` says which rule bound it.
    #[must_use]
    pub fn plan(inputs: &Inputs<'_>) -> Plan {
        let mut eligible: Vec<&Candidate> = inputs
            .candidates
            .iter()
            .filter(|candidate| candidate.mailbox_id != inputs.sender)
            .filter(|candidate| {
                !candidate
                    .sending_domain
                    .eq_ignore_ascii_case(inputs.sender_domain)
            })
            .collect();

        let before_caps = eligible.len();
        eligible.retain(|candidate| candidate.receive_headroom > 0);
        let receive_capped = eligible.len() < before_caps;

        let before_cooldown = eligible.len();
        eligible.retain(|candidate| match candidate.last_paired_on {
            None => true,
            Some(last) => (inputs.today - last).num_days() >= inputs.cooldown_days,
        });
        let cooldown_capped = eligible.len() < before_cooldown;

        // Stratify: round-robin across ESPs so the day is not all one provider
        // when the pool contains more than one.
        let mut by_esp: Vec<(Option<String>, Vec<&Candidate>)> = Vec::new();
        for candidate in eligible {
            let key = candidate.esp.clone();
            match by_esp.iter_mut().find(|(esp, _)| *esp == key) {
                Some((_, bucket)) => bucket.push(candidate),
                None => by_esp.push((key, vec![candidate])),
            }
        }
        // Prefer an ESP that is not the sender's: cross-provider traffic is the
        // only kind that produces an external authentication verdict.
        by_esp.sort_by_key(|(esp, _)| u8::from(esp.as_deref() == inputs.sender_esp));

        let mut chosen = Vec::new();
        let wanted = usize::try_from(inputs.wanted).unwrap_or(usize::MAX);
        let mut cursor = 0_usize;
        while chosen.len() < wanted {
            let mut took_any = false;
            for (_, bucket) in &by_esp {
                if chosen.len() >= wanted {
                    break;
                }
                if let Some(candidate) = bucket.get(cursor) {
                    chosen.push(Chosen {
                        recipient: candidate.mailbox_id,
                        recipient_workspace: candidate.workspace_id,
                        recipient_domain: candidate.sending_domain.clone(),
                        recipient_esp: candidate.esp.clone(),
                    });
                    took_any = true;
                }
            }
            if !took_any {
                break;
            }
            cursor = cursor.saturating_add(1);
        }

        let capped_by = if chosen.len() < wanted {
            if cooldown_capped {
                Some(super::curve::CappedBy::PoolSize)
            } else if receive_capped {
                Some(super::curve::CappedBy::ReceiveCaps)
            } else {
                Some(super::curve::CappedBy::PoolSize)
            }
        } else {
            None
        };

        Plan {
            pairings: chosen,
            capped_by,
        }
    }
}

// ── spam rescue ─────────────────────────────────────────────────────────────

/// Getting a warmup message out of spam, and recording what the server said.
pub mod rescue {
    /// One action in the rescue ladder.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Action {
        /// Find the message, wherever it landed.
        Locate,
        /// Move it into the inbox.
        MoveToInbox,
        /// Tell the provider it is not spam.
        MarkNotSpam,
        /// Mark it read, after a simulated dwell.
        MarkRead,
        /// Mark it important.
        MarkImportant,
        /// Add the sender to contacts.
        AddToContacts,
        /// Move it out of a promotions-style tab.
        MoveToPrimary,
        /// Reply to it.
        Reply,
    }

    impl Action {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Locate => "locate",
                Self::MoveToInbox => "move_to_inbox",
                Self::MarkNotSpam => "mark_not_spam",
                Self::MarkRead => "mark_read",
                Self::MarkImportant => "mark_important",
                Self::AddToContacts => "add_to_contacts",
                Self::MoveToPrimary => "move_to_primary",
                Self::Reply => "reply",
            }
        }
    }

    /// The ladder for a message found in spam.
    ///
    /// Order matters: marking not-spam **before** moving it is what teaches the
    /// provider, and moving first can make the not-spam signal a no-op because
    /// the message is no longer in the junk folder.
    #[must_use]
    pub fn ladder_for_spam(mark_important: bool, add_contact: bool) -> Vec<Action> {
        let mut ladder = vec![
            Action::Locate,
            Action::MarkNotSpam,
            Action::MoveToInbox,
            Action::MarkRead,
        ];
        if mark_important {
            ladder.push(Action::MarkImportant);
        }
        if add_contact {
            ladder.push(Action::AddToContacts);
        }
        ladder
    }

    /// The ladder for a message found in a promotions-style tab.
    #[must_use]
    pub fn ladder_for_tab() -> Vec<Action> {
        vec![Action::Locate, Action::MoveToPrimary, Action::MarkRead]
    }

    /// The ladder for a message found where it should be.
    ///
    /// Still not empty: read emulation is what makes the traffic look like
    /// traffic rather than like a delivery test.
    #[must_use]
    pub fn ladder_for_inbox(mark_important: bool) -> Vec<Action> {
        let mut ladder = vec![Action::Locate, Action::MarkRead];
        if mark_important {
            ladder.push(Action::MarkImportant);
        }
        ladder
    }

    /// Should this message be acted on at all, given the configured share?
    ///
    /// `spam_protection_pct` is a share of pool mail, not a probability per
    /// message, so the decision is deterministic in the message's own id — the
    /// same message always gets the same answer, and a retried job does not
    /// flip it.
    #[must_use]
    pub fn selected(message_id: uuid::Uuid, percent: u16) -> bool {
        if percent >= 100 {
            return true;
        }
        if percent == 0 {
            return false;
        }
        let bucket = u32::from(message_id.as_bytes().last().copied().unwrap_or(0));
        let scaled = bucket.saturating_mul(100).checked_div(256).unwrap_or(0);
        scaled < u32::from(percent)
    }

    /// How long to wait before looking for a message we just sent.
    ///
    /// Long enough that the provider has filed it, short enough that a spam
    /// placement is rescued while it still counts. Backs off on each miss.
    #[must_use]
    pub fn next_probe_delay(attempt: u16) -> chrono::Duration {
        let minutes = match attempt {
            0 => 3_i64,
            1 => 10,
            2 => 30,
            3 => 90,
            _ => 240,
        };
        chrono::Duration::minutes(minutes)
    }

    /// After this many misses the message is recorded `undelivered` rather than
    /// probed forever.
    pub const MAX_PROBE_ATTEMPTS: i16 = 6;
}

// ── readiness ───────────────────────────────────────────────────────────────

/// The named gates, and the rule that a measurement we do not have is not a
/// pass.
pub mod readiness {
    /// How hard a gate is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Hardness {
        /// A failure blocks campaign sending.
        Hard,
        /// A **measured** failure blocks; an absent measurement warns and says
        /// why. This is the G2 rule.
        Conditional,
        /// Reported, never blocking.
        Advisory,
        /// Shown for context only.
        Informational,
    }

    impl Hardness {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Hard => "hard",
                Self::Conditional => "conditional",
                Self::Advisory => "advisory",
                Self::Informational => "informational",
            }
        }

        /// Parse the database spelling.
        #[must_use]
        pub fn parse(value: &str) -> Option<Self> {
            match value {
                "hard" => Some(Self::Hard),
                "conditional" => Some(Self::Conditional),
                "advisory" => Some(Self::Advisory),
                "informational" => Some(Self::Informational),
                _ => None,
            }
        }
    }

    /// What a gate concluded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Outcome {
        /// It passes.
        Pass,
        /// It fails, and we measured that.
        Fail,
        /// We could not measure it. **Not a pass.**
        Unverified,
        /// There is no data at all.
        NoData,
        /// It does not apply to this mailbox.
        NotApplicable,
    }

    impl Outcome {
        /// The database spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Pass => "pass",
                Self::Fail => "fail",
                Self::Unverified => "unverified",
                Self::NoData => "no_data",
                Self::NotApplicable => "not_applicable",
            }
        }
    }

    /// Does this outcome, at this hardness, block campaign sending?
    ///
    /// The schema asserts the same rule as a check constraint
    /// (`readiness_blocking_rule`), so a service that disagreed with it would
    /// fail to insert rather than silently letting a mailbox send.
    #[must_use]
    pub const fn blocks(hardness: Hardness, outcome: Outcome) -> bool {
        matches!(
            (hardness, outcome),
            (Hardness::Hard | Hardness::Conditional, Outcome::Fail)
        )
    }

    /// One gate's evaluation.
    #[derive(Debug, Clone, PartialEq)]
    pub struct GateResult {
        /// The gate.
        pub key: String,
        /// What it concluded.
        pub outcome: Outcome,
        /// The hardness in force.
        pub hardness: Hardness,
        /// Whether it is holding the mailbox back.
        pub blocking: bool,
        /// The measured value.
        pub value: serde_json::Value,
        /// The threshold.
        pub threshold: serde_json::Value,
        /// One line naming the evidence, or naming its absence.
        pub detail: String,
        /// Days until this is expected to pass, when that is computable.
        pub eta_days: Option<i32>,
    }

    /// Build a gate result, deriving `blocking` from the rule rather than from
    /// the caller.
    #[must_use]
    pub fn gate(
        key: &str,
        hardness: Hardness,
        outcome: Outcome,
        value: serde_json::Value,
        threshold: serde_json::Value,
        detail: impl Into<String>,
    ) -> GateResult {
        GateResult {
            key: key.to_owned(),
            outcome,
            hardness,
            blocking: blocks(hardness, outcome),
            value,
            threshold,
            detail: detail.into(),
            eta_days: None,
        }
    }

    /// A numeric gate: pass when `value >= required`.
    #[must_use]
    pub fn at_least(
        key: &str,
        hardness: Hardness,
        value: i64,
        required: i64,
        detail: impl Into<String>,
    ) -> GateResult {
        let outcome = if value >= required {
            Outcome::Pass
        } else {
            Outcome::Fail
        };
        let mut result = gate(
            key,
            hardness,
            outcome,
            serde_json::json!(value),
            serde_json::json!(required),
            detail,
        );
        if outcome == Outcome::Fail {
            let remaining = required.saturating_sub(value);
            result.eta_days = i32::try_from(remaining).ok();
        }
        result
    }

    /// A ratio gate that reports `no_data` rather than zero when nothing has
    /// been measured.
    ///
    /// Rendering an unmeasured ratio as `0.0` is exactly the "reads healthy
    /// while mail is in spam" failure the whole design exists to kill — in
    /// reverse, it reads broken while nothing is wrong, which is just as bad
    /// because the operator learns to ignore it.
    #[must_use]
    pub fn ratio_at_least(
        key: &str,
        hardness: Hardness,
        measured: Option<f64>,
        required: f64,
        sample: i64,
        min_sample: i64,
        no_data_detail: &str,
    ) -> GateResult {
        match measured {
            Some(value) if sample >= min_sample => {
                let outcome = if value >= required {
                    Outcome::Pass
                } else {
                    Outcome::Fail
                };
                gate(
                    key,
                    hardness,
                    outcome,
                    serde_json::json!(value),
                    serde_json::json!(required),
                    format!("Measured over {sample} resolved placements."),
                )
            }
            _ => gate(
                key,
                hardness,
                Outcome::NoData,
                serde_json::Value::Null,
                serde_json::json!(required),
                no_data_detail.to_owned(),
            ),
        }
    }

    /// Is this mailbox ready for campaigns?
    ///
    /// Ready means **no gate is blocking**, not "every gate passed": an
    /// advisory failure and an unverified conditional gate are both visible and
    /// neither stops sending.
    #[must_use]
    pub fn is_ready(gates: &[GateResult]) -> bool {
        !gates.iter().any(|gate| gate.blocking)
    }

    /// The gates currently holding a mailbox back.
    #[must_use]
    pub fn blocking(gates: &[GateResult]) -> Vec<&GateResult> {
        gates.iter().filter(|gate| gate.blocking).collect()
    }

    /// Days until the mailbox is expected to be ready, when that is computable.
    ///
    /// The maximum across blocking gates, because they must all clear. `None`
    /// when any blocking gate has no estimate — a made-up date is worse than
    /// no date.
    #[must_use]
    pub fn eta_days(gates: &[GateResult]) -> Option<i32> {
        let blocking = blocking(gates);
        if blocking.is_empty() {
            return Some(0);
        }
        blocking
            .iter()
            .map(|gate| gate.eta_days)
            .try_fold(0_i32, |worst, eta| eta.map(|eta| worst.max(eta)))
    }
}

// ── analytics ───────────────────────────────────────────────────────────────

/// Warmup analytics, and the caveat that ships with every number.
pub mod analytics {
    /// The honesty caveat rendered next to every placement figure.
    ///
    /// Part of the API contract rather than the documentation: a client that
    /// renders the ratio without it is rendering a number that will be read as
    /// "94% of my cold email reaches the inbox", which it is not.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct Caveat {
        /// The sentence itself.
        pub text: String,
        /// How many mailboxes the figure was measured against.
        pub pool_participants: i32,
        /// How many distinct providers.
        pub pool_providers: i32,
        /// How many distinct domains.
        pub pool_domains: i32,
        /// Whether the pool is concentrated enough that the figure generalises
        /// poorly.
        pub concentrated: bool,
    }

    impl Caveat {
        /// Build the caveat for a pool of this shape.
        #[must_use]
        pub fn for_pool(participants: i32, providers: i32, domains: i32) -> Self {
            let concentrated = providers <= 1 || domains < 2;
            let text = if concentrated {
                format!(
                    "Measured only in the {participants} mailboxes inside your own warmup \
                     pool — {providers} provider(s), {domains} domain(s). That tells you \
                     very little about how other providers will treat this mail. It is not \
                     a measurement of inbox placement at arbitrary recipients."
                )
            } else {
                format!(
                    "Measured only in the {participants} mailboxes inside your own warmup \
                     pool, across {providers} providers and {domains} domains. It is not a \
                     measurement of inbox placement at arbitrary recipients."
                )
            };
            Self {
                text,
                pool_participants: participants,
                pool_providers: providers,
                pool_domains: domains,
                concentrated,
            }
        }
    }

    /// Totals across a series.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
    pub struct Totals {
        /// Messages sent.
        pub sent: i64,
        /// Landed in the inbox.
        pub landed_inbox: i64,
        /// Landed in spam.
        pub landed_spam: i64,
        /// Rescued out of spam.
        pub rescued_from_spam: i64,
        /// Never found.
        pub not_found: i64,
    }

    impl Totals {
        /// The placement ratio, or `None` when nothing has resolved.
        ///
        /// **Never `0.0` for "we do not know yet."** The denominator is
        /// resolved placements only; an unmeasured ratio is not a number.
        #[must_use]
        #[allow(
            clippy::cast_precision_loss,
            reason = "these are per-mailbox placement counts; a count large enough to exceed f64's 53-bit mantissa cannot arise from a warmup pool"
        )]
        pub fn placement_ratio(&self) -> Option<f64> {
            let resolved = self
                .landed_inbox
                .saturating_add(self.landed_spam)
                .saturating_add(self.not_found);
            if resolved <= 0 {
                return None;
            }
            let ratio = self.landed_inbox as f64 / resolved as f64;
            ratio.is_finite().then_some(ratio)
        }
    }
}

// ── filter tags ─────────────────────────────────────────────────────────────

/// Generate a filter tag.
///
/// `^[A-Za-z0-9]{6,16}$`, from the OS random source, so the tag is not
/// guessable from the mailbox id and a rule keyed on it cannot be triggered by
/// anybody else's mail.
#[must_use]
pub fn generate_filter_tag() -> String {
    use rand::Rng as _;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const LENGTH: usize = 12;
    let mut rng = rand::rng();
    (0..LENGTH)
        .map(|_| {
            let index = rng.random_range(0..ALPHABET.len());
            char::from(ALPHABET.get(index).copied().unwrap_or(b'A'))
        })
        .collect()
}

// ── the service ─────────────────────────────────────────────────────────────

/// Warmup use cases.
#[derive(Debug, Clone)]
pub struct WarmupService {
    ctx: AppCtx,
}

impl WarmupService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// A workspace's pools.
    pub async fn pools(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Vec<repo::PoolRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("pool"))?;
        repo::pools(&mut conn, workspace)
            .await
            .map_err(map_db("pool"))
    }

    /// The workspace's private pool, created on first use.
    pub async fn default_pool(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        created_by: Option<UserId>,
    ) -> Result<repo::PoolRow, DomainError> {
        let mut tx = scope.begin(self.ctx.pool()).await.map_err(map_db("pool"))?;
        let pool = repo::default_pool(&mut tx, workspace, created_by)
            .await
            .map_err(map_db("pool"))?;
        commit(tx).await.map_err(map_db("pool"))?;
        Ok(pool)
    }

    /// A mailbox's warmup settings.
    pub async fn settings(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<repo::SettingRow, DomainError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup settings"))?;
        let row = repo::settings(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("warmup settings"))?;
        commit(tx).await.map_err(map_db("warmup settings"))?;
        Ok(row)
    }

    /// Patch a mailbox's warmup settings.
    pub async fn patch_settings(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        patch: &repo::SettingPatch,
    ) -> Result<repo::SettingRow, DomainError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup settings"))?;
        // The settings upsert locks the current row. A partial change must be
        // checked against the values that the same transaction will keep.
        let current = repo::settings(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("warmup settings"))?;
        validate_volume(patch, current.ramp_start, current.daily_limit)?;
        if let Some(pool) = patch.pool_id {
            require_pool(&mut tx, workspace, pool).await?;
            if current.enabled && current.pool_id != Some(pool) {
                return Err(DomainError::whole_request(
                    "pool_change",
                    "Stop warmup before you change pools.",
                ));
            }
        }
        let row = repo::patch_settings(&mut tx, workspace, current, patch)
            .await
            .map_err(map_db("warmup settings"))?;
        commit(tx).await.map_err(map_db("warmup settings"))?;
        Ok(row)
    }

    /// Turn warmup on for a mailbox, joining a pool and minting a filter tag.
    ///
    /// The pool defaults to the workspace's private one, so enabling warmup
    /// never requires the operator to first understand what a pool is.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the receive cap is clamped non-negative and floored before conversion, float-to-int `as` saturates, and the try_from clamps to i32::MAX"
    )]
    pub async fn enable(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        pool: Option<WarmupPoolId>,
        actor: Option<UserId>,
    ) -> Result<repo::SettingRow, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;

        let mailbox_row = mailbox_repo::find(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;

        let pool_id = match pool {
            Some(pool) => {
                require_pool(&mut tx, workspace, pool).await?;
                pool
            }
            None => {
                repo::default_pool(&mut tx, workspace, actor)
                    .await
                    .map_err(map_db("pool"))?
                    .id
            }
        };

        let settings = repo::enable(&mut tx, workspace, mailbox, pool_id, now)
            .await
            .map_err(map_db("warmup"))?;

        let sending_domain = mailbox_row
            .email
            .split_once('@')
            .map(|(_, domain)| domain.to_owned());
        let receive_cap = f64::from(settings.daily_limit) * settings.receive_cap_multiplier;
        repo::join_pool(
            &mut tx,
            workspace,
            pool_id,
            mailbox,
            i32::try_from(receive_cap.max(0.0).floor() as i64).unwrap_or(i32::MAX),
            mailbox_row.esp.as_deref(),
            sending_domain.as_deref(),
            actor,
        )
        .await
        .map_err(map_db("pool"))?;

        if repo::current_filter_tag(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("warmup"))?
            .is_none()
        {
            repo::rotate_filter_tag(
                &mut tx,
                workspace,
                mailbox,
                &generate_filter_tag(),
                actor,
                now,
            )
            .await
            .map_err(map_db("warmup"))?;
        }

        commit(tx).await.map_err(map_db("warmup"))?;
        Ok(settings)
    }

    /// Turn warmup off.
    pub async fn disable(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        auto_reason: Option<&str>,
    ) -> Result<repo::SettingRow, DomainError> {
        let now = self.ctx.now();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        let row = repo::disable(&mut tx, workspace, mailbox, auto_reason, now)
            .await
            .map_err(map_db("warmup"))?;
        commit(tx).await.map_err(map_db("warmup"))?;
        Ok(row)
    }

    /// Mint a fresh filter tag, keeping the old one addressable.
    ///
    /// The old tag's window closes rather than the row being overwritten, so
    /// mail already in flight under it is still findable by the rescue poller.
    pub async fn regenerate_filter_tag(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        actor: Option<UserId>,
    ) -> Result<(String, DateTime<Utc>), DomainError> {
        let now = self.ctx.now();
        let tag = generate_filter_tag();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        repo::rotate_filter_tag(&mut tx, workspace, mailbox, &tag, actor, now)
            .await
            .map_err(map_db("warmup"))?;
        commit(tx).await.map_err(map_db("warmup"))?;
        Ok((tag, now))
    }

    /// Plan one mailbox's warmup day.
    ///
    /// Returns the chosen pairings and, when there were fewer than the ramp
    /// asked for, which rule capped it. **Nothing is invented to fill the gap.**
    #[allow(
        clippy::too_many_lines,
        reason = "one day's plan built in order: ramp target, reservations, ESP-stratified pairing, cooldown and receive caps. The ordering is what keeps volume capped rather than faked"
    )]
    pub async fn plan_day(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        today: NaiveDate,
    ) -> Result<pairing::Plan, DomainError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;

        let settings = repo::settings(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("warmup"))?;
        let Some(pool_id) = settings.pool_id.filter(|_| settings.enabled) else {
            return Ok(pairing::Plan {
                pairings: Vec::new(),
                capped_by: Some(curve::CappedBy::Operator),
            });
        };
        let mailbox_row = mailbox_repo::find(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        let prior = mailbox_repo::accrued_ramp_days_before(&mut tx, workspace, mailbox, today)
            .await
            .map_err(map_db("mailbox"))?;
        let shape = shape_for(&settings);
        let full = curve::target(
            &shape,
            u32::try_from(prior.saturating_add(1)).unwrap_or(u32::MAX),
        ) >= shape.daily_limit;
        repo::mark_ramp_state(&mut tx, workspace, mailbox, full)
            .await
            .map_err(map_db("warmup"))?;
        repo::refresh_receive_capacity(&mut tx, workspace, mailbox, today)
            .await
            .map_err(map_db("warmup"))?;
        let mut wanted = daily_cap(&settings, prior, today);

        let sender_domain = mailbox_row
            .email
            .split_once('@')
            .map_or_else(String::new, |(_, domain)| domain.to_owned());
        let (candidates, reserved) =
            candidates_for_day(&mut tx, workspace, mailbox, pool_id, &settings, today).await?;
        wanted = wanted.saturating_sub(reserved);
        let plan = pairing::plan(&pairing::Inputs {
            sender: mailbox,
            sender_domain: &sender_domain,
            sender_esp: mailbox_row.esp.as_deref(),
            candidates: &candidates,
            wanted,
            cooldown_days: i64::from(settings.pair_cooldown_days).max(1),
            today,
        });

        let rows: Vec<repo::NewPairing> = plan
            .pairings
            .iter()
            .map(|chosen| repo::NewPairing {
                id: repo::WarmupPairingId::new(),
                workspace_id: workspace,
                recipient_workspace_id: chosen.recipient_workspace,
                pool_id,
                sender_mailbox_id: mailbox,
                recipient_mailbox_id: chosen.recipient,
                paired_on: today,
                planned_count: 1,
                sender_esp: mailbox_row.esp.clone(),
                recipient_esp: chosen.recipient_esp.clone(),
                sender_domain: sender_domain.clone(),
                recipient_domain: chosen.recipient_domain.clone(),
                pair_count_to_date: 0,
            })
            .collect();
        repo::insert_pairings(&mut tx, &rows)
            .await
            .map_err(map_db("warmup"))?;
        crate::jobs::placement_test::schedule_pairs(&mut tx, &rows, self.ctx.now())
            .await
            .map_err(map_db("warmup"))?;

        commit(tx).await.map_err(map_db("warmup"))?;
        Ok(plan)
    }

    /// A mailbox's warmup readiness, gate by gate.
    ///
    /// Every gate is returned individually so the operator sees which one is
    /// holding, rather than a single "not ready".
    #[allow(
        clippy::too_many_lines,
        reason = "every readiness gate evaluated and reported individually, including the conditional G2 rule; the flat list is the auditable form"
    )]
    pub async fn readiness(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
    ) -> Result<Vec<readiness::GateResult>, DomainError> {
        let now = self.ctx.now();
        let today = now.date_naive();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;

        let definitions = mailbox_repo::gate_definitions(&mut tx, workspace)
            .await
            .map_err(map_db("mailbox"))?;
        let accrued = mailbox_repo::accrued_ramp_days(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("mailbox"))?;
        let cumulative = repo::cumulative_sends(&mut tx, workspace, mailbox)
            .await
            .map_err(map_db("warmup"))?;
        let partner_domains =
            repo::distinct_partner_domains(&mut tx, mailbox, today - Duration::days(7))
                .await
                .map_err(map_db("warmup"))?;
        let stats = repo::daily_stats(
            &mut tx,
            workspace,
            mailbox,
            today - Duration::days(7),
            today,
        )
        .await
        .map_err(map_db("warmup"))?;
        let auth_failures = mailbox_repo::recent_auth_failures(
            &mut tx,
            workspace,
            mailbox,
            now - Duration::days(7),
        )
        .await
        .map_err(map_db("mailbox"))?;

        let totals = stats
            .iter()
            .fold(analytics::Totals::default(), |mut acc, day| {
                acc.sent = acc.sent.saturating_add(i64::from(day.sent));
                acc.landed_inbox = acc.landed_inbox.saturating_add(i64::from(day.landed_inbox));
                acc.landed_spam = acc.landed_spam.saturating_add(i64::from(day.landed_spam));
                acc.rescued_from_spam = acc
                    .rescued_from_spam
                    .saturating_add(i64::from(day.rescued_from_spam));
                acc.not_found = acc.not_found.saturating_add(i64::from(day.not_found));
                acc
            });

        let hardness_of = |key: &str| {
            definitions
                .iter()
                .find(|definition| definition.key == key && definition.enabled)
                .and_then(|definition| readiness::Hardness::parse(&definition.hardness))
        };
        let required_of = |key: &str, fallback: i64| {
            definitions
                .iter()
                .find(|definition| definition.key == key)
                .and_then(|definition| definition.threshold.get("required").cloned())
                .and_then(|value| value.as_i64())
                .unwrap_or(fallback)
        };

        let mut gates = Vec::new();
        if let Some(hardness) = hardness_of("days_warming") {
            gates.push(readiness::at_least(
                "days_warming",
                hardness,
                accrued,
                required_of("days_warming", 14),
                "Ramp days accrue only on days this mailbox completed a successful \
                 outbound. Idle days do not count.",
            ));
        }
        if let Some(hardness) = hardness_of("cumulative_pool_sends") {
            gates.push(readiness::at_least(
                "cumulative_pool_sends",
                hardness,
                cumulative,
                required_of("cumulative_pool_sends", 150),
                "Warmup messages sent into your pool.",
            ));
        }
        if let Some(hardness) = hardness_of("distinct_partner_domains") {
            gates.push(readiness::at_least(
                "distinct_partner_domains",
                hardness,
                partner_domains,
                required_of("distinct_partner_domains", 8),
                "Distinct partner domains engaged in the last 7 days. A pool where every \
                 partner is on one domain is one relationship, not eight.",
            ));
        }
        if let Some(hardness) = hardness_of("pool_placement_ratio") {
            gates.push(readiness::ratio_at_least(
                "pool_placement_ratio",
                hardness,
                totals.placement_ratio(),
                0.90,
                totals.sent,
                30,
                "No warmup placement has resolved yet, so there is no ratio to report. \
                 This is not a zero.",
            ));
        }
        if let Some(hardness) = hardness_of("no_recent_auth_errors") {
            let outcome = if auth_failures == 0 {
                readiness::Outcome::Pass
            } else {
                readiness::Outcome::Fail
            };
            gates.push(readiness::gate(
                "no_recent_auth_errors",
                hardness,
                outcome,
                serde_json::json!(auth_failures),
                serde_json::json!(0),
                "IMAP and SMTP authentication failures in the last 7 days.",
            ));
        }

        for gate in &gates {
            mailbox_repo::upsert_readiness(
                &mut tx,
                workspace,
                mailbox,
                &mailbox_repo::NewReadinessState {
                    gate_key: gate.key.clone(),
                    outcome: gate.outcome.as_str().to_owned(),
                    hardness: gate.hardness.as_str().to_owned(),
                    blocking: gate.blocking,
                    value: gate.value.clone(),
                    threshold: gate.threshold.clone(),
                    detail: Some(gate.detail.clone()),
                    evidence: serde_json::json!({}),
                    evidence_count: None,
                    eta_days: gate.eta_days,
                },
                now,
            )
            .await
            .map_err(map_db("mailbox"))?;
        }

        commit(tx).await.map_err(map_db("warmup"))?;
        Ok(gates)
    }

    /// A mailbox's warmup analytics, with its caveat.
    pub async fn analytics(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        days: i64,
    ) -> Result<
        (
            Vec<repo::DailyStatRow>,
            analytics::Totals,
            analytics::Caveat,
        ),
        DomainError,
    > {
        let today = self.ctx.now().date_naive();
        let from = today - Duration::days(days.clamp(1, 365));
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        let series = repo::daily_stats(&mut conn, workspace, mailbox, from, today)
            .await
            .map_err(map_db("warmup"))?;
        let totals = series
            .iter()
            .fold(analytics::Totals::default(), |mut acc, day| {
                acc.sent = acc.sent.saturating_add(i64::from(day.sent));
                acc.landed_inbox = acc.landed_inbox.saturating_add(i64::from(day.landed_inbox));
                acc.landed_spam = acc.landed_spam.saturating_add(i64::from(day.landed_spam));
                acc.rescued_from_spam = acc
                    .rescued_from_spam
                    .saturating_add(i64::from(day.rescued_from_spam));
                acc.not_found = acc.not_found.saturating_add(i64::from(day.not_found));
                acc
            });
        let latest = series.last();
        let caveat = analytics::Caveat::for_pool(
            latest.map_or(0, |day| day.pool_participant_count),
            latest.map_or(0, |day| day.pool_provider_count),
            latest.map_or(0, |day| day.pool_domain_count),
        );
        Ok((series, totals, caveat))
    }

    /// A pool's composition, for the honesty widget.
    ///
    /// `workspace` must be the one `scope` was built for; `0208`'s function
    /// refuses any other, which is what makes passing it a boundary.
    pub async fn pool_composition(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        pool: WarmupPoolId,
    ) -> Result<repo::PoolComposition, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("pool"))?;
        repo::pool_composition(&mut conn, workspace, pool)
            .await
            .map_err(map_db("pool"))
    }

    /// The provider filter recipes, with the mailbox's current tag substituted.
    pub async fn filter_recipes(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        provider: Option<&str>,
    ) -> Result<Vec<repo::FilterRecipeRow>, DomainError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(map_db("warmup"))?;
        let tag = repo::current_filter_tag(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db("warmup"))?
            .map(|(tag, _)| tag);
        let mut recipes = repo::filter_recipes(&mut conn, provider)
            .await
            .map_err(map_db("warmup"))?;
        if let Some(tag) = tag {
            for recipe in &mut recipes {
                recipe.filter_query = recipe.filter_query.replace("{tag}", &tag);
            }
        }
        Ok(recipes)
    }
}

fn validate_volume(patch: &repo::SettingPatch, start: i32, limit: i32) -> Result<(), DomainError> {
    let first_day = patch.ramp_start.unwrap_or(start);
    let daily = patch.daily_limit.unwrap_or(limit);
    if first_day > daily {
        return Err(DomainError::field(
            if patch.ramp_start.is_some() {
                "/ramp_start"
            } else {
                "/daily_limit"
            },
            "out_of_range",
            format!(
                "The first day is set to {first_day} emails. Reduce it to {daily} or raise the daily limit."
            ),
        ));
    }
    Ok(())
}

/// Is this a Saturday or a Sunday?
#[must_use]
pub fn is_weekend(date: NaiveDate) -> bool {
    use chrono::Datelike as _;
    matches!(date.weekday(), chrono::Weekday::Sat | chrono::Weekday::Sun)
}

/// Commit a transaction, mapping sqlx's own error into the persistence error.
async fn commit(tx: sqlx::Transaction<'static, sqlx::Postgres>) -> Result<(), tp_db::DbError> {
    tx.commit().await.map_err(tp_db::DbError::from)
}

/// Turn a persistence failure into a domain error without leaking SQL.
fn map_db(resource: &'static str) -> impl Fn(tp_db::DbError) -> DomainError {
    move |error| match error {
        tp_db::DbError::NotFound { .. } => {
            DomainError::whole_request("not_found", format!("no such {resource}"))
        }
        tp_db::DbError::Conflict { .. } => {
            DomainError::whole_request("conflict", format!("that {resource} already exists"))
        }
        other => DomainError::whole_request("storage_failed", other.to_string()),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn volume_checks_use_the_unchanged_half_of_a_partial_patch() {
        let mut patch = repo::SettingPatch {
            daily_limit: Some(1),
            ..Default::default()
        };
        let error = validate_volume(&patch, 2, 10).expect_err("first day exceeds limit");
        assert_eq!(
            error.field_errors()[0].pointer.as_deref(),
            Some("/daily_limit")
        );
        patch.ramp_start = Some(1);
        assert!(validate_volume(&patch, 2, 10).is_ok());
        patch.daily_limit = None;
        patch.ramp_start = Some(11);
        let error = validate_volume(&patch, 2, 10).expect_err("limit is unchanged");
        assert_eq!(
            error.field_errors()[0].pointer.as_deref(),
            Some("/ramp_start")
        );
    }

    fn shape() -> curve::Shape {
        curve::Shape {
            start: 2,
            growth: 1.15,
            step: 1,
            daily_limit: 40,
            plateau_from_day: 18,
            disable_slow_warmup: false,
        }
    }

    // ── the curve ───────────────────────────────────────────────────────────

    #[test]
    fn day_one_is_the_start() {
        assert_eq!(curve::target(&shape(), 1), 2);
    }

    #[test]
    fn the_curve_climbs_monotonically_and_never_passes_the_ceiling() {
        let shape = shape();
        let mut previous = 0;
        for day in 1..=60 {
            let volume = curve::target(&shape, day);
            assert!(volume >= previous, "day {day} went backwards");
            assert!(
                volume <= shape.daily_limit,
                "day {day} exceeded the ceiling"
            );
            previous = volume;
        }
        assert_eq!(curve::target(&shape, 60), shape.daily_limit);
    }

    #[test]
    fn disabling_the_slow_warmup_goes_straight_to_the_ceiling() {
        let mut shape = shape();
        shape.disable_slow_warmup = true;
        assert_eq!(curve::target(&shape, 1), shape.daily_limit);
    }

    #[test]
    fn a_zero_growth_rate_is_clamped_so_the_curve_still_moves() {
        let mut shape = shape();
        shape.growth = 0.0;
        // Clamped to 1.0, so growth is additive only rather than collapsing.
        assert!(curve::target(&shape, 5) > curve::target(&shape, 1));
    }

    #[test]
    fn weekend_damping_reduces_rather_than_zeroing_because_zero_is_a_signature() {
        assert_eq!(curve::damp(20, 30), 14);
        assert_eq!(curve::damp(20, 0), 20);
        assert_eq!(curve::damp(20, 100), 0);
    }

    #[test]
    fn the_steady_state_tracks_campaign_volume_between_a_floor_and_a_ceiling() {
        assert_eq!(curve::steady_state(200, 0.15, 8, 40), 30);
        assert_eq!(curve::steady_state(10, 0.15, 8, 40), 8, "floor applies");
        assert_eq!(
            curve::steady_state(1000, 0.15, 8, 40),
            40,
            "ceiling applies"
        );
    }

    // ── pairing ─────────────────────────────────────────────────────────────

    fn candidate(domain: &str, esp: &str, headroom: u32) -> pairing::Candidate {
        pairing::Candidate {
            mailbox_id: MailboxId::new(),
            workspace_id: WorkspaceId::new(),
            sending_domain: domain.to_owned(),
            esp: Some(esp.to_owned()),
            receive_headroom: headroom,
            last_paired_on: None,
        }
    }

    fn inputs(
        sender: MailboxId,
        candidates: &[pairing::Candidate],
        wanted: u32,
    ) -> pairing::Inputs<'_> {
        pairing::Inputs {
            sender,
            sender_domain: "acme.com",
            sender_esp: Some("google"),
            candidates,
            wanted,
            cooldown_days: 5,
            today: NaiveDate::from_ymd_opt(2026, 8, 6).unwrap(),
        }
    }

    #[test]
    fn a_pairing_never_crosses_within_one_sending_domain() {
        // Self-domain traffic teaches a provider nothing about external
        // reputation, which is the whole point of the exchange.
        let sender = MailboxId::new();
        let candidates = vec![
            candidate("acme.com", "google", 10),
            candidate("other.com", "microsoft", 10),
        ];
        let plan = pairing::plan(&inputs(sender, &candidates, 5));
        assert_eq!(plan.pairings.len(), 1);
        assert_eq!(plan.pairings[0].recipient_domain, "other.com");
    }

    #[test]
    fn a_partner_within_the_cooldown_is_skipped() {
        let sender = MailboxId::new();
        let mut recent = candidate("b.com", "microsoft", 10);
        recent.last_paired_on = Some(NaiveDate::from_ymd_opt(2026, 8, 4).unwrap());
        let candidates = vec![recent, candidate("c.com", "zoho", 10)];
        let plan = pairing::plan(&inputs(sender, &candidates, 5));
        assert_eq!(plan.pairings.len(), 1);
        assert_eq!(plan.pairings[0].recipient_domain, "c.com");
    }

    #[test]
    fn a_partner_past_the_cooldown_is_eligible_again() {
        let sender = MailboxId::new();
        let mut old = candidate("b.com", "microsoft", 10);
        old.last_paired_on = Some(NaiveDate::from_ymd_opt(2026, 7, 20).unwrap());
        let candidates = vec![old];
        let plan = pairing::plan(&inputs(sender, &candidates, 1));
        assert_eq!(plan.pairings.len(), 1);
    }

    #[test]
    fn a_partner_with_no_receive_headroom_is_skipped() {
        // A mailbox that receives far more than it sends is not symmetric
        // traffic and looks like exactly what it is.
        let sender = MailboxId::new();
        let candidates = vec![
            candidate("b.com", "microsoft", 0),
            candidate("c.com", "zoho", 4),
        ];
        let plan = pairing::plan(&inputs(sender, &candidates, 5));
        assert_eq!(plan.pairings.len(), 1);
        assert_eq!(plan.pairings[0].recipient_domain, "c.com");
    }

    #[test]
    fn a_small_pool_caps_volume_rather_than_faking_it() {
        // The binding requirement: never invent a partner, never pair the same
        // two mailboxes twice in a day.
        let sender = MailboxId::new();
        let candidates = vec![
            candidate("b.com", "microsoft", 10),
            candidate("c.com", "zoho", 10),
        ];
        let plan = pairing::plan(&inputs(sender, &candidates, 20));
        assert_eq!(plan.pairings.len(), 2);
        assert_eq!(plan.capped_by, Some(curve::CappedBy::PoolSize));
        let unique: std::collections::BTreeSet<_> =
            plan.pairings.iter().map(|p| p.recipient).collect();
        assert_eq!(unique.len(), 2, "no partner may appear twice in a day");
    }

    #[test]
    fn a_full_plan_reports_no_cap() {
        let sender = MailboxId::new();
        let candidates = vec![
            candidate("b.com", "microsoft", 10),
            candidate("c.com", "zoho", 10),
        ];
        let plan = pairing::plan(&inputs(sender, &candidates, 2));
        assert_eq!(plan.pairings.len(), 2);
        assert_eq!(plan.capped_by, None);
    }

    #[test]
    fn pairing_prefers_a_provider_that_is_not_the_senders_own() {
        // Cross-provider traffic is the only kind that produces an external
        // authentication verdict.
        let sender = MailboxId::new();
        let candidates = vec![
            candidate("b.com", "google", 10),
            candidate("c.com", "microsoft", 10),
        ];
        let plan = pairing::plan(&inputs(sender, &candidates, 1));
        assert_eq!(plan.pairings[0].recipient_esp.as_deref(), Some("microsoft"));
    }

    #[test]
    fn an_empty_pool_produces_no_pairings_and_says_why() {
        let plan = pairing::plan(&inputs(MailboxId::new(), &[], 5));
        assert!(plan.pairings.is_empty());
        assert_eq!(plan.capped_by, Some(curve::CappedBy::PoolSize));
    }

    // ── rescue ──────────────────────────────────────────────────────────────

    #[test]
    fn the_spam_ladder_marks_not_spam_before_moving() {
        // Moving first can make the not-spam signal a no-op, because the
        // message is no longer in the junk folder when it is sent.
        let ladder = rescue::ladder_for_spam(true, true);
        let not_spam = ladder
            .iter()
            .position(|action| *action == rescue::Action::MarkNotSpam)
            .unwrap();
        let moved = ladder
            .iter()
            .position(|action| *action == rescue::Action::MoveToInbox)
            .unwrap();
        assert!(not_spam < moved);
    }

    #[test]
    fn an_inbox_placement_still_gets_read_emulation() {
        let ladder = rescue::ladder_for_inbox(false);
        assert!(ladder.contains(&rescue::Action::MarkRead));
        assert!(!ladder.contains(&rescue::Action::MoveToInbox));
    }

    #[test]
    fn rescue_selection_is_deterministic_so_a_retry_does_not_flip_it() {
        let id = uuid::Uuid::now_v7();
        let first = rescue::selected(id, 50);
        for _ in 0..10 {
            assert_eq!(rescue::selected(id, 50), first);
        }
        assert!(rescue::selected(id, 100));
        assert!(!rescue::selected(id, 0));
    }

    #[test]
    fn placement_probes_back_off_and_stop() {
        assert!(rescue::next_probe_delay(0) < rescue::next_probe_delay(1));
        assert!(rescue::next_probe_delay(1) < rescue::next_probe_delay(3));
        assert_eq!(rescue::next_probe_delay(9), rescue::next_probe_delay(20));
        const { assert!(rescue::MAX_PROBE_ATTEMPTS > 0) };
    }

    // ── readiness ───────────────────────────────────────────────────────────

    #[test]
    fn a_hard_gate_blocks_on_failure_and_an_advisory_one_does_not() {
        assert!(readiness::blocks(
            readiness::Hardness::Hard,
            readiness::Outcome::Fail
        ));
        assert!(!readiness::blocks(
            readiness::Hardness::Advisory,
            readiness::Outcome::Fail
        ));
    }

    #[test]
    fn a_conditional_gate_blocks_a_measured_failure_and_only_warns_on_absence() {
        // The G2 rule. Same-tenant delivery does not run inbound
        // SPF/DKIM/DMARC evaluation, so the gate was either unsatisfiable or
        // falsely passing before this rule existed.
        assert!(readiness::blocks(
            readiness::Hardness::Conditional,
            readiness::Outcome::Fail
        ));
        assert!(!readiness::blocks(
            readiness::Hardness::Conditional,
            readiness::Outcome::Unverified
        ));
        assert!(!readiness::blocks(
            readiness::Hardness::Conditional,
            readiness::Outcome::NoData
        ));
    }

    #[test]
    fn an_unmeasured_ratio_gate_reports_no_data_rather_than_zero() {
        let gate = readiness::ratio_at_least(
            "pool_placement_ratio",
            readiness::Hardness::Hard,
            None,
            0.90,
            0,
            30,
            "Nothing has resolved yet.",
        );
        assert_eq!(gate.outcome, readiness::Outcome::NoData);
        assert!(!gate.blocking, "absence of measurement is not a failure");
        assert_eq!(gate.value, serde_json::Value::Null);
    }

    #[test]
    fn a_ratio_below_the_minimum_sample_is_no_data_however_good_it_looks() {
        let gate = readiness::ratio_at_least(
            "pool_placement_ratio",
            readiness::Hardness::Hard,
            Some(1.0),
            0.90,
            4,
            30,
            "Not enough resolved placements yet.",
        );
        assert_eq!(
            gate.outcome,
            readiness::Outcome::NoData,
            "a ratio computed from four events is not a measurement"
        );
    }

    #[test]
    fn a_numeric_gate_reports_how_far_off_it_is() {
        let gate = readiness::at_least("days_warming", readiness::Hardness::Hard, 6, 14, "x");
        assert_eq!(gate.outcome, readiness::Outcome::Fail);
        assert!(gate.blocking);
        assert_eq!(gate.eta_days, Some(8));
    }

    #[test]
    fn readiness_is_the_absence_of_blockers_not_the_presence_of_every_pass() {
        let gates = vec![
            readiness::at_least("days_warming", readiness::Hardness::Hard, 20, 14, "x"),
            readiness::gate(
                "reverse_dns_matches_helo",
                readiness::Hardness::Advisory,
                readiness::Outcome::Fail,
                serde_json::json!(false),
                serde_json::json!(true),
                "informational on Google egress",
            ),
        ];
        assert!(readiness::is_ready(&gates));
        assert!(readiness::blocking(&gates).is_empty());
        assert_eq!(readiness::eta_days(&gates), Some(0));
    }

    #[test]
    fn the_eta_is_the_worst_blocking_gate_and_is_absent_when_any_is_unknown() {
        let known = vec![
            readiness::at_least("a", readiness::Hardness::Hard, 6, 14, "x"),
            readiness::at_least("b", readiness::Hardness::Hard, 100, 150, "x"),
        ];
        assert_eq!(readiness::eta_days(&known), Some(50));

        let unknown = vec![
            readiness::at_least("a", readiness::Hardness::Hard, 6, 14, "x"),
            readiness::gate(
                "b",
                readiness::Hardness::Hard,
                readiness::Outcome::Fail,
                serde_json::Value::Null,
                serde_json::Value::Null,
                "no estimate",
            ),
        ];
        assert_eq!(
            readiness::eta_days(&unknown),
            None,
            "a made-up date is worse than no date"
        );
    }

    // ── analytics ───────────────────────────────────────────────────────────

    #[test]
    fn an_unresolved_placement_ratio_is_none_and_never_zero() {
        assert_eq!(analytics::Totals::default().placement_ratio(), None);
    }

    #[test]
    fn the_placement_ratio_denominator_is_resolved_placements_only() {
        let totals = analytics::Totals {
            sent: 100,
            landed_inbox: 90,
            landed_spam: 8,
            rescued_from_spam: 8,
            not_found: 2,
        };
        let ratio = totals.placement_ratio().unwrap();
        assert!((ratio - 0.9).abs() < 1e-9);
    }

    #[test]
    fn a_single_provider_pool_gets_the_stronger_caveat() {
        let caveat = analytics::Caveat::for_pool(6, 1, 6);
        assert!(caveat.concentrated);
        assert!(caveat.text.contains("very little"));
        assert!(
            caveat
                .text
                .contains("not a measurement of inbox placement at arbitrary")
        );
    }

    #[test]
    fn even_a_diverse_pool_keeps_the_caveat_because_it_is_still_your_own_pool() {
        let caveat = analytics::Caveat::for_pool(40, 4, 12);
        assert!(!caveat.concentrated);
        assert!(caveat.text.contains("your own warmup pool"));
    }

    // ── tags ────────────────────────────────────────────────────────────────

    #[test]
    fn a_filter_tag_matches_the_columns_pattern_and_is_not_repeated() {
        let first = generate_filter_tag();
        assert!(first.len() >= 6 && first.len() <= 16);
        assert!(first.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(first, generate_filter_tag());
    }

    #[test]
    fn weekends_are_identified_correctly() {
        assert!(is_weekend(NaiveDate::from_ymd_opt(2026, 8, 8).unwrap()));
        assert!(is_weekend(NaiveDate::from_ymd_opt(2026, 8, 9).unwrap()));
        assert!(!is_weekend(NaiveDate::from_ymd_opt(2026, 8, 6).unwrap()));
    }
}
